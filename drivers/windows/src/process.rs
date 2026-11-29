//! Win32 Windows Job Object + Pipe/ConPTY `ProcessSupervisor` (`docs/ARCHITECTURE.md` §7.2).
//!
//! Zero-race containment:
//! 1. Create a fresh non-inheritable Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
//! 2. Call `CreateProcessW` with `CREATE_SUSPENDED` and scrubbed `CREATE_UNICODE_ENVIRONMENT`.
//! 3. Attach the process to the Job Object via `AssignProcessToJobObject`.
//! 4. Call `ResumeThread` so zero child instructions run outside Job Object containment.

use std::collections::{BTreeMap, HashMap};
use std::ffi::c_void;
use std::fs::File;
use std::io::{Read, Write};
use std::mem::size_of;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

use blackveil_driver_common::MAX_PROC_OUTPUT_CHUNK_BYTES;
use blackveil_driver_common::error::{DriverError, DriverResult};
use blackveil_driver_common::rpc::{
    JobExitedNotification, JobKilledBy, JsonRpcNotification, OkResult, OutboundFrame, PriorityLane,
    ProcKillAllParams, ProcKillAllResult, ProcKillJobParams, ProcKillJobResult,
    ProcOutputNotification, ProcOutputStream, ProcResizePtyParams, ProcSpawnParams,
    ProcSpawnResult, ProcWriteStdinParams, ProcWriteStdinResult, StdinEncoding,
};
use blackveil_driver_common::traits::ProcessSupervisor;
use tracing::{debug, info, warn};
use windows::Win32::Foundation::{
    CloseHandle, HANDLE, HANDLE_FLAG_INHERIT, HANDLE_FLAGS, SetHandleInformation,
};
use windows::Win32::Security::SECURITY_ATTRIBUTES;
use windows::Win32::System::Console::{
    COORD, ClosePseudoConsole, CreatePseudoConsole, HPCON, ResizePseudoConsole,
};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};
use windows::Win32::System::Pipes::CreatePipe;
use windows::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, INFINITE,
    InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, PROCESS_INFORMATION,
    ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject,
};
use windows::core::{PCWSTR, PWSTR};

use crate::writer::WriterChannels;

const PIPE_READ_CHUNK_BYTES: usize = 32 * 1024;
const TERMINATE_WAIT_MS: u32 = 1500;
const DEFAULT_PTY_COLS: u16 = 120;
const DEFAULT_PTY_ROWS: u16 = 32;

struct PseudoConsoleHandle(HPCON);

// SAFETY: `HPCON` is an opaque kernel pseudoconsole handle safe to send across
// threads and closed exclusively by `PseudoConsoleHandle::drop` once all I/O is done.
unsafe impl Send for PseudoConsoleHandle {}
// SAFETY: `ResizePseudoConsole` / `ClosePseudoConsole` are synchronized via `Mutex`.
unsafe impl Sync for PseudoConsoleHandle {}

impl Drop for PseudoConsoleHandle {
    fn drop(&mut self) {
        // SAFETY: `self.0` was returned by `CreatePseudoConsole` and is dropped at most once.
        unsafe { ClosePseudoConsole(self.0) };
    }
}

struct SendableHandle(OwnedHandle);

impl SendableHandle {
    fn as_win32(&self) -> HANDLE {
        HANDLE(self.0.as_raw_handle())
    }
}

struct ProcThreadAttrList {
    _buffer: Vec<usize>,
    ptr: LPPROC_THREAD_ATTRIBUTE_LIST,
}

impl ProcThreadAttrList {
    fn new(attribute_count: u32) -> DriverResult<Self> {
        let mut size: usize = 0;
        // SAFETY: Querying required byte size by passing `None` attribute list.
        let _ =
            unsafe { InitializeProcThreadAttributeList(None, attribute_count, Some(0), &mut size) };
        if size == 0 {
            return Err(DriverError::SpawnFailed(
                "InitializeProcThreadAttributeList returned zero size".to_owned(),
            ));
        }

        let words = size.div_ceil(size_of::<usize>());
        let mut buffer = vec![0usize; words];
        let ptr = LPPROC_THREAD_ATTRIBUTE_LIST(buffer.as_mut_ptr().cast());

        // SAFETY: `buffer` is `usize`-aligned and holds at least `size` bytes.
        unsafe {
            InitializeProcThreadAttributeList(Some(ptr), attribute_count, Some(0), &mut size)
        }
        .map_err(|err| DriverError::SpawnFailed(format!("attr list init failed: {err}")))?;

        Ok(Self {
            _buffer: buffer,
            ptr,
        })
    }

    fn update(&mut self, attribute: usize, value: *const c_void, size: usize) -> DriverResult<()> {
        // SAFETY: `self.ptr` was initialized by `InitializeProcThreadAttributeList` and
        // `value` points to valid data of `size` bytes pinned by caller for `CreateProcessW`.
        unsafe { UpdateProcThreadAttribute(self.ptr, 0, attribute, Some(value), size, None, None) }
            .map_err(|err| {
                DriverError::SpawnFailed(format!("UpdateProcThreadAttribute failed: {err}"))
            })
    }
}

impl Drop for ProcThreadAttrList {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` was successfully initialized in `ProcThreadAttrList::new`.
        unsafe { DeleteProcThreadAttributeList(self.ptr) };
    }
}

struct TrackedJob {
    job_id: String,
    span_id: String,
    job_handle: Mutex<Option<SendableHandle>>,
    process_handle: OwnedHandle,
    stdin_write: Mutex<Option<File>>,
    pty: Mutex<Option<PseudoConsoleHandle>>,
    kill_reason: Mutex<Option<JobKilledBy>>,
    terminated: AtomicBool,
    output_seq: AtomicU64,
    started_at: Instant,
}

/// Windows `ProcessSupervisor` managing isolated Job Objects and ConPTY/pipe streams.
pub struct WindowsProcessSupervisor {
    writer: WriterChannels,
    next_job_seq: AtomicU64,
    jobs: Arc<Mutex<HashMap<String, Arc<TrackedJob>>>>,
}

impl WindowsProcessSupervisor {
    #[must_use]
    pub fn new(writer: WriterChannels) -> Self {
        Self {
            writer,
            next_job_seq: AtomicU64::new(1),
            jobs: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Kills all tracked jobs and returns the count alongside the reason enum.
    pub fn kill_all_with_kind(&self, kind: JobKilledBy, reason: &str) -> DriverResult<usize> {
        let active: Vec<Arc<TrackedJob>> = {
            let mut map = self
                .jobs
                .lock()
                .map_err(|_| DriverError::Internal("jobs mutex poisoned".to_owned()))?;
            map.drain().map(|(_, job)| job).collect()
        };

        let count = active.len();
        for job in active {
            terminate_tracked_job(&job, kind, reason);
        }
        Ok(count)
    }
}

impl ProcessSupervisor for WindowsProcessSupervisor {
    fn spawn(&self, params: ProcSpawnParams) -> DriverResult<ProcSpawnResult> {
        if params.cmd.trim().is_empty() {
            return Err(DriverError::InvalidParams(
                "cmd must not be empty".to_owned(),
            ));
        }

        let job_seq = self.next_job_seq.fetch_add(1, Ordering::Relaxed);
        let job_id = format!("job_{}_{job_seq}", std::process::id());

        // 1. Create non-inheritable Job Object with KILL_ON_JOB_CLOSE.
        let job_handle = create_kill_on_close_job()?;

        // 2. Build scrubbed environment block (never logged; only allowlist + overrides).
        let env_block =
            build_environment_block(&params.env_allowlist, params.env_overrides.as_ref());

        // 3. Build Windows command line and wide CWD.
        let cmdline_str = format_windows_command_line(&params.cmd, &params.args);
        let mut cmdline_wide: Vec<u16> = cmdline_str
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let cwd_wide: Option<Vec<u16>> = if params.cwd.trim().is_empty() {
            None
        } else {
            Some(
                params
                    .cwd
                    .encode_utf16()
                    .chain(std::iter::once(0))
                    .collect(),
            )
        };

        // 4. Allocate pipes (and ConPTY if requested) and spawn CREATE_SUSPENDED.
        let spawn_artifacts = if params.pty {
            spawn_with_conpty(&mut cmdline_wide, cwd_wide.as_deref(), &env_block, &params)?
        } else {
            spawn_with_pipes(&mut cmdline_wide, cwd_wide.as_deref(), &env_block)?
        };

        // 5. Attach process to Job Object BEFORE calling ResumeThread.
        // SAFETY: `job_handle` and `spawn_artifacts.process_handle` are valid Win32 handles
        // and the child process is currently suspended.
        let assign_res = unsafe {
            AssignProcessToJobObject(
                job_handle.as_win32(),
                HANDLE(spawn_artifacts.process_handle.as_raw_handle()),
            )
        };
        if let Err(err) = assign_res {
            // SAFETY: Child failed containment attachment; terminate immediately before any user code runs.
            unsafe {
                let _ = TerminateProcess(HANDLE(spawn_artifacts.process_handle.as_raw_handle()), 1);
            }
            return Err(DriverError::SpawnFailed(format!(
                "AssignProcessToJobObject failed: {err}"
            )));
        }

        // 6. Resume the primary thread now that Job Object containment is guaranteed.
        // SAFETY: `thread_handle` is a valid suspended thread handle from `CreateProcessW`.
        let resume_rc =
            unsafe { ResumeThread(HANDLE(spawn_artifacts.thread_handle.as_raw_handle())) };
        // Close thread handle regardless of resume status.
        drop(spawn_artifacts.thread_handle);
        if resume_rc == u32::MAX {
            // SAFETY: Terminate job if `ResumeThread` failed.
            unsafe {
                let _ = TerminateJobObject(job_handle.as_win32(), 1);
            }
            return Err(DriverError::SpawnFailed("ResumeThread failed".to_owned()));
        }

        let pid = spawn_artifacts.pid;
        let tracked = Arc::new(TrackedJob {
            job_id: job_id.clone(),
            span_id: params.span_id.clone(),
            job_handle: Mutex::new(Some(job_handle)),
            process_handle: spawn_artifacts.process_handle,
            stdin_write: Mutex::new(Some(spawn_artifacts.stdin_write)),
            pty: Mutex::new(spawn_artifacts.pty),
            kill_reason: Mutex::new(None),
            terminated: AtomicBool::new(false),
            output_seq: AtomicU64::new(0),
            started_at: Instant::now(),
        });

        {
            let mut map = self
                .jobs
                .lock()
                .map_err(|_| DriverError::Internal("jobs mutex poisoned".to_owned()))?;
            map.insert(job_id.clone(), Arc::clone(&tracked));
        }

        info!(
            job_id = %job_id,
            span_id = %params.span_id,
            pid,
            pty = params.pty,
            allowlist_len = params.env_allowlist.len(),
            "spawned contained process"
        );

        // 7. Start stdout / stderr (or PTY output) reader threads and process exit waiter.
        let mut reader_handles = Vec::with_capacity(2);
        if let Some(h) = spawn_output_reader(
            Arc::clone(&tracked),
            spawn_artifacts.stdout_read,
            if params.pty {
                ProcOutputStream::Pty
            } else {
                ProcOutputStream::Stdout
            },
            self.writer.clone(),
        ) {
            reader_handles.push(h);
        }
        if let Some(stderr_read) = spawn_artifacts.stderr_read
            && let Some(h) = spawn_output_reader(
                Arc::clone(&tracked),
                stderr_read,
                ProcOutputStream::Stderr,
                self.writer.clone(),
            )
        {
            reader_handles.push(h);
        }
        spawn_exit_waiter(
            Arc::clone(&tracked),
            Arc::clone(&self.jobs),
            reader_handles,
            self.writer.clone(),
        );

        Ok(ProcSpawnResult { job_id, pid })
    }

    fn write_stdin(&self, params: ProcWriteStdinParams) -> DriverResult<ProcWriteStdinResult> {
        let job = {
            let map = self
                .jobs
                .lock()
                .map_err(|_| DriverError::Internal("jobs mutex poisoned".to_owned()))?;
            map.get(&params.job_id)
                .cloned()
                .ok_or_else(|| DriverError::JobNotFound(params.job_id.clone()))?
        };

        let bytes = match params.encoding {
            StdinEncoding::Utf8 => params.data.into_bytes(),
            StdinEncoding::Base64 => decode_base64(&params.data)?,
        };

        let mut guard = job
            .stdin_write
            .lock()
            .map_err(|_| DriverError::Internal("stdin mutex poisoned".to_owned()))?;

        let mut bytes_written = 0usize;
        if !bytes.is_empty() {
            let file = guard.as_mut().ok_or_else(|| {
                DriverError::JobNotFound(format!("stdin already closed for {}", params.job_id))
            })?;
            file.write_all(&bytes)
                .map_err(|err| DriverError::Internal(format!("stdin write failed: {err}")))?;
            file.flush()
                .map_err(|err| DriverError::Internal(format!("stdin flush failed: {err}")))?;
            bytes_written = bytes.len();
        }

        // Take and close the write end outside the mutex lock so EOF is delivered immediately
        // after flush without holding `job.stdin_write` across handle close.
        let closed_handle = if params.close_stdin {
            guard.take()
        } else {
            None
        };
        drop(guard);
        drop(closed_handle);

        Ok(ProcWriteStdinResult { bytes_written })
    }

    fn resize_pty(&self, params: ProcResizePtyParams) -> DriverResult<OkResult> {
        let job = {
            let map = self
                .jobs
                .lock()
                .map_err(|_| DriverError::Internal("jobs mutex poisoned".to_owned()))?;
            map.get(&params.job_id)
                .cloned()
                .ok_or_else(|| DriverError::JobNotFound(params.job_id.clone()))?
        };

        let guard = job
            .pty
            .lock()
            .map_err(|_| DriverError::Internal("pty mutex poisoned".to_owned()))?;
        let pty = guard.as_ref().ok_or_else(|| {
            DriverError::InvalidParams(format!("job {} is not a ConPTY session", params.job_id))
        })?;

        let cols = i16::try_from(params.cols).unwrap_or(i16::MAX);
        let rows = i16::try_from(params.rows).unwrap_or(i16::MAX);
        // SAFETY: `pty.0` is an active `HPCON` protected by `job.pty` mutex.
        unsafe { ResizePseudoConsole(pty.0, COORD { X: cols, Y: rows }) }
            .map_err(|err| DriverError::Internal(format!("ResizePseudoConsole failed: {err}")))?;

        Ok(OkResult::success())
    }

    fn kill_job(&self, params: ProcKillJobParams) -> DriverResult<ProcKillJobResult> {
        let job = {
            let mut map = self
                .jobs
                .lock()
                .map_err(|_| DriverError::Internal("jobs mutex poisoned".to_owned()))?;
            map.remove(&params.job_id)
        };

        let Some(job) = job else {
            return Ok(ProcKillJobResult { terminated: false });
        };

        terminate_tracked_job(&job, JobKilledBy::KillJob, &params.reason);
        Ok(ProcKillJobResult { terminated: true })
    }

    fn kill_all(&self, params: ProcKillAllParams) -> DriverResult<ProcKillAllResult> {
        let terminated_jobs = self.kill_all_with_kind(JobKilledBy::KillAll, &params.reason)?;
        Ok(ProcKillAllResult {
            terminated_jobs,
            active_handoff_aborted: false,
        })
    }

    fn active_job_count(&self) -> usize {
        self.jobs.lock().map_or(0, |map| map.len())
    }
}

struct SpawnArtifacts {
    pid: u32,
    process_handle: OwnedHandle,
    thread_handle: OwnedHandle,
    stdin_write: File,
    stdout_read: File,
    stderr_read: Option<File>,
    pty: Option<PseudoConsoleHandle>,
}

fn create_kill_on_close_job() -> DriverResult<SendableHandle> {
    // SAFETY: Creating an anonymous non-inheritable Windows Job Object.
    let raw_job = unsafe { CreateJobObjectW(None, None) }
        .map_err(|err| DriverError::SpawnFailed(format!("CreateJobObjectW failed: {err}")))?;

    // SAFETY: `raw_job` is a newly created valid `HANDLE` owned exclusively here.
    let owned_job = unsafe { OwnedHandle::from_raw_handle(raw_job.0) };

    let mut limit_info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limit_info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

    let info_size = u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
        .map_err(|err| DriverError::SpawnFailed(err.to_string()))?;

    // SAFETY: `owned_job` is a valid Job Object handle and `limit_info` is properly initialized.
    unsafe {
        SetInformationJobObject(
            HANDLE(owned_job.as_raw_handle()),
            JobObjectExtendedLimitInformation,
            (&raw const limit_info).cast(),
            info_size,
        )
    }
    .map_err(|err| DriverError::SpawnFailed(format!("SetInformationJobObject failed: {err}")))?;

    Ok(SendableHandle(owned_job))
}

fn create_pipe_pair(inheritable_handles: bool) -> DriverResult<(OwnedHandle, OwnedHandle)> {
    let mut read_raw = HANDLE::default();
    let mut write_raw = HANDLE::default();

    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: inheritable_handles.into(),
    };

    // SAFETY: `read_raw`, `write_raw`, and `sa` are valid stack locals.
    unsafe { CreatePipe(&mut read_raw, &mut write_raw, Some(&sa), 0) }
        .map_err(|err| DriverError::SpawnFailed(format!("CreatePipe failed: {err}")))?;

    // SAFETY: `CreatePipe` succeeded and returned two distinct valid pipe handles.
    let read_owned = unsafe { OwnedHandle::from_raw_handle(read_raw.0) };
    // SAFETY: See above.
    let write_owned = unsafe { OwnedHandle::from_raw_handle(write_raw.0) };

    Ok((read_owned, write_owned))
}

fn clear_inherit_flag(handle: &OwnedHandle) -> DriverResult<()> {
    // SAFETY: `handle` is a valid open Win32 handle; clearing `HANDLE_FLAG_INHERIT`
    // prevents parent pipe ends from leaking into child processes.
    unsafe {
        SetHandleInformation(
            HANDLE(handle.as_raw_handle()),
            HANDLE_FLAG_INHERIT.0,
            HANDLE_FLAGS(0),
        )
    }
    .map_err(|err| DriverError::SpawnFailed(format!("SetHandleInformation failed: {err}")))
}

fn spawn_with_pipes(
    cmdline_wide: &mut [u16],
    cwd_wide: Option<&[u16]>,
    env_block: &[u16],
) -> DriverResult<SpawnArtifacts> {
    let (stdin_read, stdin_write) = create_pipe_pair(true)?;
    let (stdout_read, stdout_write) = create_pipe_pair(true)?;
    let (stderr_read, stderr_write) = create_pipe_pair(true)?;

    clear_inherit_flag(&stdin_write)?;
    clear_inherit_flag(&stdout_read)?;
    clear_inherit_flag(&stderr_read)?;

    let mut handle_list = [
        HANDLE(stdin_read.as_raw_handle()),
        HANDLE(stdout_write.as_raw_handle()),
        HANDLE(stderr_write.as_raw_handle()),
    ];

    let mut attr_list = ProcThreadAttrList::new(1)?;
    attr_list.update(
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
        handle_list.as_mut_ptr().cast(),
        size_of::<[HANDLE; 3]>(),
    )?;

    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = u32::try_from(size_of::<STARTUPINFOEXW>()).unwrap_or(0);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = handle_list[0];
    startup.StartupInfo.hStdOutput = handle_list[1];
    startup.StartupInfo.hStdError = handle_list[2];
    startup.lpAttributeList = attr_list.ptr;

    let mut proc_info = PROCESS_INFORMATION::default();
    let cwd_pcwstr = cwd_wide.map_or_else(PCWSTR::null, |c| PCWSTR(c.as_ptr()));

    // SAFETY: `cmdline_wide` is mutable null-terminated UTF-16, `env_block` is double-null
    // terminated UTF-16, `startup` points to an initialized `ProcThreadAttrList` containing
    // only the 3 child pipe handles, and `CREATE_SUSPENDED` prevents execution before Job attach.
    unsafe {
        CreateProcessW(
            PCWSTR::null(),
            Some(PWSTR(cmdline_wide.as_mut_ptr())),
            None,
            None,
            true,
            CREATE_SUSPENDED
                | CREATE_NO_WINDOW
                | EXTENDED_STARTUPINFO_PRESENT
                | CREATE_UNICODE_ENVIRONMENT,
            Some(env_block.as_ptr().cast()),
            cwd_pcwstr,
            &raw const startup.StartupInfo,
            &raw mut proc_info,
        )
    }
    .map_err(|err| DriverError::SpawnFailed(format!("CreateProcessW failed: {err}")))?;

    // Drop child-side pipe ends in the parent immediately so EOF propagates cleanly.
    drop(stdin_read);
    drop(stdout_write);
    drop(stderr_write);

    // SAFETY: `proc_info.hProcess` and `proc_info.hThread` are valid handles from `CreateProcessW`.
    let process_handle = unsafe { OwnedHandle::from_raw_handle(proc_info.hProcess.0) };
    // SAFETY: See above.
    let thread_handle = unsafe { OwnedHandle::from_raw_handle(proc_info.hThread.0) };

    Ok(SpawnArtifacts {
        pid: proc_info.dwProcessId,
        process_handle,
        thread_handle,
        stdin_write: File::from(stdin_write),
        stdout_read: File::from(stdout_read),
        stderr_read: Some(File::from(stderr_read)),
        pty: None,
    })
}

fn spawn_with_conpty(
    cmdline_wide: &mut [u16],
    cwd_wide: Option<&[u16]>,
    env_block: &[u16],
    params: &ProcSpawnParams,
) -> DriverResult<SpawnArtifacts> {
    let (pty_in_read, pty_in_write) = create_pipe_pair(false)?;
    let (pty_out_read, pty_out_write) = create_pipe_pair(false)?;

    let cols = i16::try_from(params.cols.unwrap_or(DEFAULT_PTY_COLS)).unwrap_or(i16::MAX);
    let rows = i16::try_from(params.rows.unwrap_or(DEFAULT_PTY_ROWS)).unwrap_or(i16::MAX);

    // SAFETY: Both `pty_in_read` and `pty_out_write` are valid open pipe handles.
    let hpcon = unsafe {
        CreatePseudoConsole(
            COORD { X: cols, Y: rows },
            HANDLE(pty_in_read.as_raw_handle()),
            HANDLE(pty_out_write.as_raw_handle()),
            0,
        )
    }
    .map_err(|err| DriverError::SpawnFailed(format!("CreatePseudoConsole failed: {err}")))?;

    let pty_handle = PseudoConsoleHandle(hpcon);

    let mut attr_list = ProcThreadAttrList::new(1)?;
    attr_list.update(
        PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
        hpcon.0 as *const c_void,
        size_of::<HPCON>(),
    )?;

    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = u32::try_from(size_of::<STARTUPINFOEXW>()).unwrap_or(0);
    startup.lpAttributeList = attr_list.ptr;

    let mut proc_info = PROCESS_INFORMATION::default();
    let cwd_pcwstr = cwd_wide.map_or_else(PCWSTR::null, |c| PCWSTR(c.as_ptr()));

    // SAFETY: `cmdline_wide` is mutable null-terminated UTF-16, `env_block` is double-null
    // terminated UTF-16, `startup` references the ConPTY attribute list, and `CREATE_SUSPENDED`
    // holds the child until Job Object attachment completes.
    unsafe {
        CreateProcessW(
            PCWSTR::null(),
            Some(PWSTR(cmdline_wide.as_mut_ptr())),
            None,
            None,
            false,
            CREATE_SUSPENDED
                | CREATE_NO_WINDOW
                | EXTENDED_STARTUPINFO_PRESENT
                | CREATE_UNICODE_ENVIRONMENT,
            Some(env_block.as_ptr().cast()),
            cwd_pcwstr,
            &raw const startup.StartupInfo,
            &raw mut proc_info,
        )
    }
    .map_err(|err| DriverError::SpawnFailed(format!("CreateProcessW (ConPTY) failed: {err}")))?;

    // Close child-side pipe handles passed into ConPTY so EOF delivers on ClosePseudoConsole.
    drop(pty_in_read);
    drop(pty_out_write);

    // SAFETY: `proc_info.hProcess` and `proc_info.hThread` are valid handles from `CreateProcessW`.
    let process_handle = unsafe { OwnedHandle::from_raw_handle(proc_info.hProcess.0) };
    // SAFETY: See above.
    let thread_handle = unsafe { OwnedHandle::from_raw_handle(proc_info.hThread.0) };

    Ok(SpawnArtifacts {
        pid: proc_info.dwProcessId,
        process_handle,
        thread_handle,
        stdin_write: File::from(pty_in_write),
        stdout_read: File::from(pty_out_read),
        stderr_read: None,
        pty: Some(pty_handle),
    })
}

fn terminate_tracked_job(job: &Arc<TrackedJob>, kind: JobKilledBy, reason: &str) {
    if job.terminated.swap(true, Ordering::SeqCst) {
        return;
    }

    if let Ok(mut guard) = job.kill_reason.lock() {
        *guard = Some(kind);
    }

    // Close stdin so any blocking reads inside child exit promptly.
    if let Ok(mut stdin_guard) = job.stdin_write.lock() {
        let _ = stdin_guard.take();
    }

    if let Ok(mut job_guard) = job.job_handle.lock()
        && let Some(handle) = job_guard.take()
    {
        // SAFETY: `handle` is an active Job Object handle; `TerminateJobObject` kills all
        // processes in the job tree atomically.
        if let Err(err) = unsafe { TerminateJobObject(handle.as_win32(), 1) } {
            warn!(job_id = %job.job_id, error = %err, reason, "TerminateJobObject returned error");
        }
        // Dropping `handle` closes the Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`).
        drop(handle);
    }

    if let Ok(mut pty_guard) = job.pty.lock() {
        let _ = pty_guard.take();
    }

    // Wait briefly for kernel process teardown so callers immediately see 0 surviving children.
    // SAFETY: `job.process_handle` is a valid process handle kept alive on `TrackedJob`.
    unsafe {
        let _ = WaitForSingleObject(
            HANDLE(job.process_handle.as_raw_handle()),
            TERMINATE_WAIT_MS,
        );
    }

    debug!(job_id = %job.job_id, reason, "terminated job tree");
}

fn spawn_output_reader(
    job: Arc<TrackedJob>,
    mut file: File,
    stream: ProcOutputStream,
    writer: WriterChannels,
) -> Option<thread::JoinHandle<()>> {
    let job_id_for_log = job.job_id.clone();
    let thread_name = format!("bv-proc-out-{job_id_for_log}");
    match thread::Builder::new().name(thread_name).spawn(move || {
        let mut buf = vec![0u8; PIPE_READ_CHUNK_BYTES];
        loop {
            match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let raw = &buf[..n];
                    let (encoding, chunk, truncated) = encode_proc_output_chunk(raw);
                    let seq = job.output_seq.fetch_add(1, Ordering::Relaxed);
                    if let Ok(params) = serde_json::to_value(ProcOutputNotification {
                        job_id: job.job_id.clone(),
                        span_id: job.span_id.clone(),
                        stream,
                        seq,
                        encoding,
                        chunk,
                        truncated,
                    }) {
                        let _ = writer.send(
                            PriorityLane::Standard,
                            OutboundFrame::Notification(JsonRpcNotification::new(
                                "driver.proc_output",
                                params,
                            )),
                        );
                    }
                }
                Err(err) => {
                    debug!(job_id = %job.job_id, error = %err, "pipe reader ended");
                    break;
                }
            }
        }
    }) {
        Ok(handle) => Some(handle),
        Err(err) => {
            warn!(job_id = %job_id_for_log, error = %err, "failed to spawn proc output reader thread");
            None
        }
    }
}

fn spawn_exit_waiter(
    job: Arc<TrackedJob>,
    jobs_map: Arc<Mutex<HashMap<String, Arc<TrackedJob>>>>,
    reader_handles: Vec<thread::JoinHandle<()>>,
    writer: WriterChannels,
) {
    let job_id_for_log = job.job_id.clone();
    let thread_name = format!("bv-proc-wait-{job_id_for_log}");
    if let Err(err) = thread::Builder::new().name(thread_name).spawn(move || {
        // SAFETY: `job.process_handle` is a valid Win32 process handle owned by `TrackedJob`.
        unsafe {
            let _ = WaitForSingleObject(HANDLE(job.process_handle.as_raw_handle()), INFINITE);
        }

        let mut exit_code_u32: u32 = 1;
        // SAFETY: `job.process_handle` is valid and the process has signaled termination.
        let _ = unsafe {
            GetExitCodeProcess(
                HANDLE(job.process_handle.as_raw_handle()),
                &raw mut exit_code_u32,
            )
        };
        let exit_code = i32::from_ne_bytes(exit_code_u32.to_ne_bytes());

        if let Ok(mut map) = jobs_map.lock() {
            map.remove(&job.job_id);
        }

        if let Ok(mut pty_guard) = job.pty.lock() {
            let _ = pty_guard.take();
        }
        if let Ok(mut job_guard) = job.job_handle.lock() {
            let _ = job_guard.take();
        }

        // Wait for stdout/stderr reader threads to drain any buffered pipe output
        // before emitting `driver.job_exited`.
        for handle in reader_handles {
            let _ = handle.join();
        }

        let killed_by = job
            .kill_reason
            .lock()
            .ok()
            .and_then(|g| *g)
            .unwrap_or(JobKilledBy::Normal);
        let duration_ms = u64::try_from(job.started_at.elapsed().as_millis()).unwrap_or(u64::MAX);

        if let Ok(params) = serde_json::to_value(JobExitedNotification {
            job_id: job.job_id.clone(),
            span_id: job.span_id.clone(),
            exit_code,
            killed_by,
            duration_ms,
        }) {
            let _ = writer.send(
                PriorityLane::Priority,
                OutboundFrame::Notification(JsonRpcNotification::new("driver.job_exited", params)),
            );
        }

        // Prevent unused CloseHandle import lint if refactored.
        let _ = CloseHandle;
    }) {
        warn!(job_id = %job_id_for_log, error = %err, "failed to spawn proc exit waiter thread");
    }
}

/// Encodes raw output bytes into UTF-8 or Base64 and enforces the `64 KB` chunk ceiling.
pub fn encode_proc_output_chunk(raw: &[u8]) -> (StdinEncoding, String, Option<bool>) {
    match std::str::from_utf8(raw) {
        Ok(text) => clamp_chunk(StdinEncoding::Utf8, text.to_owned()),
        Err(_) => clamp_chunk(StdinEncoding::Base64, encode_base64(raw)),
    }
}

fn clamp_chunk(
    encoding: StdinEncoding,
    mut chunk: String,
) -> (StdinEncoding, String, Option<bool>) {
    if chunk.len() <= MAX_PROC_OUTPUT_CHUNK_BYTES {
        return (encoding, chunk, None);
    }

    let mut limit = MAX_PROC_OUTPUT_CHUNK_BYTES;
    match encoding {
        StdinEncoding::Utf8 => {
            while !chunk.is_char_boundary(limit) {
                limit = limit.saturating_sub(1);
            }
        }
        StdinEncoding::Base64 => {
            limit -= limit % 4;
        }
    }
    chunk.truncate(limit);
    (encoding, chunk, Some(true))
}

/// Builds a scrubbed double-null-terminated UTF-16 Windows environment block.
///
/// Only variables listed in `env_allowlist` (matched case-insensitively) plus
/// explicit `env_overrides` are included—never leaking unrelated parent secrets.
fn build_environment_block(
    allowlist: &[String],
    overrides: Option<&BTreeMap<String, String>>,
) -> Vec<u16> {
    let mut entries: BTreeMap<String, (String, String)> = BTreeMap::new();

    if !allowlist.is_empty() {
        let allowed_upper: Vec<String> = allowlist.iter().map(|k| k.to_ascii_uppercase()).collect();
        for (k, v) in std::env::vars() {
            let upper = k.to_ascii_uppercase();
            if allowed_upper.iter().any(|a| a == &upper) {
                entries.insert(upper, (k, v));
            }
        }
    }

    if let Some(ov) = overrides {
        for (k, v) in ov {
            entries.insert(k.to_ascii_uppercase(), (k.clone(), v.clone()));
        }
    }

    let mut block = Vec::new();
    for (_, (k, v)) in entries {
        let entry = format!("{k}={v}");
        block.extend(entry.encode_utf16());
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    block
}

fn format_windows_command_line(cmd: &str, args: &[String]) -> String {
    let mut out = String::new();
    push_windows_arg(&mut out, cmd);
    for arg in args {
        out.push(' ');
        push_windows_arg(&mut out, arg);
    }
    out
}

fn push_windows_arg(out: &mut String, arg: &str) {
    let needs_quotes = arg.is_empty() || arg.chars().any(|c| c == ' ' || c == '\t' || c == '"');
    if !needs_quotes {
        out.push_str(arg);
        return;
    }

    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);

        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn decode_base64(input: &str) -> DriverResult<Vec<u8>> {
    fn val(b: u8) -> DriverResult<u8> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(DriverError::InvalidParams(
                "invalid base64 character in stdin payload".to_owned(),
            )),
        }
    }

    let cleaned: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !cleaned.len().is_multiple_of(4) {
        return Err(DriverError::InvalidParams(
            "base64 stdin payload length must be a multiple of 4".to_owned(),
        ));
    }

    let mut out = Vec::with_capacity((cleaned.len() / 4) * 3);
    for quad in cleaned.as_chunks::<4>().0 {
        let a = val(quad[0])?;
        let b = val(quad[1])?;
        out.push((a << 2) | (b >> 4));

        if quad[2] != b'=' {
            let c = val(quad[2])?;
            out.push((b << 4) | (c >> 2));
            if quad[3] != b'=' {
                let d = val(quad[3])?;
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crossbeam_channel::bounded;

    #[test]
    fn chunk_clamping_enforces_64kb_limit() {
        let big = vec![b'a'; MAX_PROC_OUTPUT_CHUNK_BYTES + 128];
        let (enc, chunk, truncated) = encode_proc_output_chunk(&big);
        assert_eq!(enc, StdinEncoding::Utf8);
        assert_eq!(chunk.len(), MAX_PROC_OUTPUT_CHUNK_BYTES);
        assert_eq!(truncated, Some(true));
    }

    #[test]
    fn base64_round_trip() {
        let raw = b"\x00\xffhello-blackveil\x80";
        let encoded = encode_base64(raw);
        let decoded = decode_base64(&encoded).unwrap();
        assert_eq!(decoded, raw);
    }

    #[test]
    fn env_scrubbing_excludes_unlisted_parent_vars() {
        let mut overrides = BTreeMap::new();
        overrides.insert("BLACKVEIL_TEST_VAR".to_owned(), "ok".to_owned());
        let block = build_environment_block(&[], Some(&overrides));
        let utf16 = &block[..block.len().saturating_sub(2)];
        let text = String::from_utf16(utf16).unwrap();
        assert_eq!(text, "BLACKVEIL_TEST_VAR=ok");
    }

    #[test]
    fn pipe_spawn_write_stdin_and_close_eof() {
        use crossbeam_channel::select;

        let (p_tx, p_rx) = bounded(32);
        let (s_tx, s_rx) = bounded(64);
        let supervisor = WindowsProcessSupervisor::new(WriterChannels {
            priority_tx: p_tx,
            standard_tx: s_tx,
        });

        let spawned = supervisor
            .spawn(ProcSpawnParams {
                span_id: "spn_stdin_test".to_owned(),
                cmd: "powershell.exe".to_owned(),
                args: vec![
                    "-NoLogo".to_owned(),
                    "-NoProfile".to_owned(),
                    "-NonInteractive".to_owned(),
                    "-InputFormat".to_owned(),
                    "Text".to_owned(),
                    "-Command".to_owned(),
                    "$line = [Console]::In.ReadToEnd(); [Console]::Out.WriteLine(\"GOT:$line\")"
                        .to_owned(),
                ],
                cwd: std::env::temp_dir().to_string_lossy().into_owned(),
                env_allowlist: vec![
                    "PATH".to_owned(),
                    "SystemRoot".to_owned(),
                    "SystemDrive".to_owned(),
                    "WINDIR".to_owned(),
                    "COMSPEC".to_owned(),
                    "TEMP".to_owned(),
                    "TMP".to_owned(),
                ],
                env_overrides: None,
                pty: false,
                cols: None,
                rows: None,
            })
            .expect("powershell should spawn");

        let written = supervisor
            .write_stdin(ProcWriteStdinParams {
                job_id: spawned.job_id.clone(),
                data: "hello-pipe".to_owned(),
                encoding: StdinEncoding::Utf8,
                close_stdin: true,
            })
            .expect("write_stdin with close_stdin should succeed");
        assert_eq!(written.bytes_written, 10);

        let mut stdout_collected = String::new();
        let mut stderr_collected = String::new();
        let mut observed_frames = Vec::new();
        let mut exit_info: Option<String> = None;
        let mut post_exit_deadline: Option<Instant> = None;
        let overall_deadline = Instant::now() + Duration::from_secs(25);

        loop {
            if stdout_collected.contains("GOT:hello-pipe") {
                break;
            }
            let now = Instant::now();
            let active_deadline = match post_exit_deadline {
                Some(d) => d.min(overall_deadline),
                None => overall_deadline,
            };
            if now >= active_deadline {
                break;
            }

            let step = (active_deadline - now).min(Duration::from_millis(200));
            select! {
                recv(s_rx) -> msg => match msg {
                    Ok(OutboundFrame::Notification(notif)) if notif.method == "driver.proc_output" => {
                        let stream = notif
                            .params
                            .get("stream")
                            .and_then(|v| v.as_str())
                            .unwrap_or("unknown")
                            .to_owned();
                        let chunk = notif
                            .params
                            .get("chunk")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_owned();
                        if stream == "stderr" {
                            stderr_collected.push_str(&chunk);
                        } else {
                            stdout_collected.push_str(&chunk);
                        }
                        observed_frames.push(format!("{stream}:{chunk:?}"));
                    }
                    Ok(other) => {
                        observed_frames.push(format!("other_standard:{other:?}"));
                    }
                    Err(_) => break,
                },
                recv(p_rx) -> msg => match msg {
                    Ok(OutboundFrame::Notification(notif)) if notif.method == "driver.job_exited" => {
                        exit_info = Some(notif.params.to_string());
                        // Allow pending stdout/stderr reader frames to flush after process exit.
                        if post_exit_deadline.is_none() {
                            post_exit_deadline = Some(Instant::now() + Duration::from_secs(2));
                        }
                    }
                    Ok(other) => {
                        observed_frames.push(format!("other_priority:{other:?}"));
                    }
                    Err(_) => {}
                },
                default(step) => {}
            }
        }

        assert!(
            stdout_collected.contains("GOT:hello-pipe"),
            "expected GOT:hello-pipe in stdout, got: {stdout_collected:?} (stderr={stderr_collected:?}, exit_info={exit_info:?}, frames={observed_frames:?})"
        );
    }
}
