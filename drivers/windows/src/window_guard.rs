//! Driver-layer HWND TOCTOU verification, UIPI integrity enforcement,
//! locked/secure desktop detection, and hard sensitive-window blacklisting.
//!
//! Security invariants:
//! - Runs directly inside `blackveil-driver` so even a compromised or buggy
//!   caller cannot inspect, capture, or send input to elevated, blacklisted,
//!   locked-session, or PID-drifted windows.
//! - Uses RAII guards (`OwnedHandle`, `OwnedDesktop`) for every Win32 handle.

use std::ffi::c_void;
use std::path::Path;

use blackveil_driver_common::error::{DriverError, DriverResult};
use blackveil_driver_common::rpc::{WindowBounds, WindowMeta};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, GetLastError, HANDLE, HWND, LPARAM, POINT, RECT,
};
use windows::Win32::Graphics::Gdi::ClientToScreen;
use windows::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TOKEN_ELEVATION,
    TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TokenElevation, TokenIntegrityLevel,
};
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::StationsAndDesktops::{
    CloseDesktop, DESKTOP_ACCESS_FLAGS, DESKTOP_CONTROL_FLAGS, DESKTOP_ENUMERATE,
    DESKTOP_READOBJECTS, EnumDesktopWindows, GetUserObjectInformationW, HDESK, OpenInputDesktop,
    UOI_NAME,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GA_ROOT, GA_ROOTOWNER, GetAncestor, GetClassNameW, GetClientRect,
    GetForegroundWindow, GetWindowRect, GetWindowTextLengthW, GetWindowTextW,
    GetWindowThreadProcessId, IsIconic, IsWindow, IsWindowVisible,
};
use windows::core::{BOOL, PWSTR};

const SECURITY_MANDATORY_MEDIUM_RID_VAL: u32 = 0x2000;

const PASSWORD_MANAGER_STEMS: &[&str] = &[
    "1password",
    "bitwarden",
    "keepass",
    "keepassxc",
    "dashlane",
    "protonpass",
    "proton-pass",
    "lastpass",
];

const OS_LOCK_EXE_NAMES: &[&str] = &["logonui.exe", "lockapp.exe"];

const OS_SECURITY_EXE_NAMES: &[&str] = &[
    "consent.exe",
    "credentialuibroker.exe",
    "credwiz.exe",
    "sechealthui.exe",
    "msascuil.exe",
    "smartscreen.exe",
];

const SENSITIVE_TITLE_TOKENS: &[&str] = &[
    "1password",
    "bitwarden",
    "keepassxc",
    "keepass",
    "dashlane",
    "proton pass",
    "lastpass",
    "user account control",
    "windows security",
    "windows defender",
    "windows hello",
    "credential ui",
    "enter network credentials",
    "credential manager",
];

const SENSITIVE_CLASS_NAMES: &[&str] = &[
    "credential dialog xaml host",
    "creduipassworddialog",
    "credui_window",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlacklistVerdict {
    Allowed,
    LockedSession(String),
    BlacklistDenied(String),
}

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` was obtained from a Win32 handle-creating API and is closed once.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

struct OwnedDesktop(HDESK);

impl Drop for OwnedDesktop {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` was returned by `OpenInputDesktop` and is closed once.
            unsafe {
                let _ = CloseDesktop(self.0);
            }
        }
    }
}

/// Verified snapshot of a live Win32 window returned after `window_guard` passes.
#[derive(Debug, Clone)]
pub struct VerifiedWindow {
    pub hwnd_raw: usize,
    pub meta: WindowMeta,
    pub window_rect: WindowBounds,
    pub client_rect_screen: WindowBounds,
    pub is_minimized: bool,
}

impl VerifiedWindow {
    #[must_use]
    pub fn hwnd(&self) -> HWND {
        HWND(self.hwnd_raw as *mut c_void)
    }
}

/// Parses a `"0x..."` or decimal non-zero HWND representation strictly.
pub fn parse_hwnd(raw: &str) -> DriverResult<HWND> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DriverError::InvalidParams(
            "hwnd cannot be empty".to_owned(),
        ));
    }
    let val = if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(DriverError::InvalidParams(format!(
                "invalid hex hwnd: {raw}"
            )));
        }
        usize::from_str_radix(hex, 16)
            .map_err(|_| DriverError::InvalidParams(format!("hwnd overflow: {raw}")))?
    } else {
        if !trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return Err(DriverError::InvalidParams(format!(
                "invalid hwnd '{raw}': expected hex 0x... or decimal integer"
            )));
        }
        trimmed
            .parse::<usize>()
            .map_err(|_| DriverError::InvalidParams(format!("hwnd overflow: {raw}")))?
    };

    if val == 0 {
        return Err(DriverError::InvalidParams(
            "null hwnd (0x0) is not allowed".to_owned(),
        ));
    }

    Ok(HWND(val as *mut c_void))
}

#[must_use]
pub fn format_hwnd(hwnd: HWND) -> String {
    format!("0x{:x}", hwnd.0 as usize)
}

/// Pure classifier enforcing the canonical hard sensitive-window/process blacklist.
#[must_use]
pub fn match_sensitive_window(
    exe_name: &str,
    exe_path: &str,
    title: &str,
    class_name: &str,
) -> BlacklistVerdict {
    let exe_lower = exe_name.trim().to_ascii_lowercase();
    let path_lower = exe_path.trim().to_ascii_lowercase();
    let title_lower = title.trim().to_ascii_lowercase();
    let class_lower = class_name.trim().to_ascii_lowercase();

    let stem_lower = Path::new(&exe_lower)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(&exe_lower);

    if OS_LOCK_EXE_NAMES.contains(&exe_lower.as_str()) {
        return BlacklistVerdict::LockedSession(format!(
            "OS lock/logon window '{exe_lower}' is active"
        ));
    }

    if PASSWORD_MANAGER_STEMS.contains(&stem_lower)
        || OS_SECURITY_EXE_NAMES.contains(&exe_lower.as_str())
    {
        return BlacklistVerdict::BlacklistDenied(format!(
            "sensitive process '{exe_lower}' is hard-blacklisted"
        ));
    }

    for token in PASSWORD_MANAGER_STEMS {
        if exe_lower.contains(token) || path_lower.contains(token) {
            return BlacklistVerdict::BlacklistDenied(format!(
                "sensitive executable '{exe_lower}' matched '{token}'"
            ));
        }
    }

    if SENSITIVE_CLASS_NAMES.contains(&class_lower.as_str()) {
        return BlacklistVerdict::BlacklistDenied(format!(
            "sensitive window class '{class_lower}' is hard-blacklisted"
        ));
    }

    for token in SENSITIVE_TITLE_TOKENS {
        if title_lower.contains(token) || exe_lower.contains(token) {
            return BlacklistVerdict::BlacklistDenied(format!(
                "sensitive window matched hard-blacklist token '{token}'"
            ));
        }
    }

    BlacklistVerdict::Allowed
}

/// Pure rectangle intersection helper (`width > 0 && height > 0`).
#[must_use]
pub const fn rect_intersects(a: &WindowBounds, b: &WindowBounds) -> bool {
    if a.width <= 0 || a.height <= 0 || b.width <= 0 || b.height <= 0 {
        return false;
    }
    let a_right = a.x.saturating_add(a.width);
    let a_bottom = a.y.saturating_add(a.height);
    let b_right = b.x.saturating_add(b.width);
    let b_bottom = b.y.saturating_add(b.height);

    a.x < b_right && a_right > b.x && a.y < b_bottom && a_bottom > b.y
}

/// Validates that a screen capture rectangle does not intersect any sensitive visible window.
pub fn validate_no_sensitive_overlap(
    region: &WindowBounds,
    visible_windows: &[WindowMeta],
) -> DriverResult<()> {
    for win in visible_windows {
        if !rect_intersects(region, &win.bounds) {
            continue;
        }
        if win.blacklisted {
            return Err(DriverError::BlacklistDenied(format!(
                "capture region intersects sensitive blacklisted window '{}'",
                win.exe_name
            )));
        }
        if win.is_elevated {
            return Err(DriverError::UipiElevatedWindow(format!(
                "capture region intersects elevated window '{}' (pid={})",
                win.exe_name, win.pid
            )));
        }
    }
    Ok(())
}

/// Checks whether a window metadata record passes elevation and blacklist rules.
pub fn ensure_meta_allowed(meta: &WindowMeta) -> DriverResult<()> {
    if meta.is_elevated {
        return Err(DriverError::UipiElevatedWindow(format!(
            "window {} ('{}', pid={}) is elevated; UIPI blocks non-admin automation",
            meta.hwnd, meta.exe_name, meta.pid
        )));
    }
    match match_sensitive_window(
        &meta.exe_name,
        &meta.exe_path,
        &meta.title,
        &meta.class_name,
    ) {
        BlacklistVerdict::Allowed => {
            if meta.blacklisted {
                return Err(DriverError::BlacklistDenied(format!(
                    "window {} ('{}', pid={}) is marked blacklisted",
                    meta.hwnd, meta.exe_name, meta.pid
                )));
            }
            Ok(())
        }
        BlacklistVerdict::LockedSession(reason) => Err(DriverError::LockedSession(reason)),
        BlacklistVerdict::BlacklistDenied(reason) => Err(DriverError::BlacklistDenied(reason)),
    }
}

/// Evaluates a target window together with its resolved `GA_ROOT` / `GA_ROOTOWNER` ancestors.
/// Fails closed with `LOCKED_SESSION`, `BLACKLIST_DENIED`, or `UIPI_ELEVATED_WINDOW` if the
/// target or any ancestor is locked, blacklisted, elevated, or inaccessible.
pub fn ensure_window_chain_allowed(
    target: &WindowMeta,
    ancestors: &[DriverResult<WindowMeta>],
) -> DriverResult<()> {
    ensure_meta_allowed(target)?;
    for anc in ancestors {
        match anc {
            Ok(anc_meta) => ensure_meta_allowed(anc_meta)?,
            Err(DriverError::LockedSession(msg)) => {
                return Err(DriverError::LockedSession(msg.clone()));
            }
            Err(DriverError::BlacklistDenied(msg)) => {
                return Err(DriverError::BlacklistDenied(msg.clone()));
            }
            Err(err) => {
                return Err(DriverError::UipiElevatedWindow(format!(
                    "root/owner ancestor window is inaccessible (fail-closed): {err}"
                )));
            }
        }
    }
    Ok(())
}

/// Merges ancestor elevation/blacklist findings onto `target` metadata and masks blacklisted titles.
#[must_use]
pub fn apply_ancestor_security_to_meta(
    mut target: WindowMeta,
    ancestors: &[DriverResult<WindowMeta>],
    mask_blacklisted_title: bool,
) -> WindowMeta {
    for anc in ancestors {
        match anc {
            Ok(anc_meta) => {
                if anc_meta.is_elevated {
                    target.is_elevated = true;
                }
                let verdict = match_sensitive_window(
                    &anc_meta.exe_name,
                    &anc_meta.exe_path,
                    &anc_meta.title,
                    &anc_meta.class_name,
                );
                if anc_meta.blacklisted || !matches!(verdict, BlacklistVerdict::Allowed) {
                    target.blacklisted = true;
                }
            }
            Err(_) => {
                target.is_elevated = true;
            }
        }
    }
    if mask_blacklisted_title && target.blacklisted {
        target.title = "[BLACKLISTED]".to_owned();
    }
    target
}

/// Returns `true` if `fg` equals `target` or `target`'s `GA_ROOT` ancestor.
#[must_use]
pub fn hwnd_matches_target_or_root(fg: HWND, target: HWND) -> bool {
    if fg.is_invalid() || target.is_invalid() {
        return false;
    }
    if fg == target {
        return true;
    }
    // SAFETY: `GetAncestor` returns null or the root `HWND` for `target`.
    let root = unsafe { GetAncestor(target, GA_ROOT) };
    !root.is_invalid() && fg == root
}

fn distinct_ancestors(hwnd: HWND) -> Vec<HWND> {
    let mut out = Vec::with_capacity(2);
    for flag in [GA_ROOT, GA_ROOTOWNER] {
        // SAFETY: `GetAncestor` returns null or an ancestor `HWND` for `hwnd`.
        let anc = unsafe { GetAncestor(hwnd, flag) };
        if !anc.is_invalid() && anc != hwnd && !out.contains(&anc) {
            out.push(anc);
        }
    }
    out
}

fn inspect_window_summary(hwnd: HWND) -> DriverResult<WindowMeta> {
    // SAFETY: `IsWindow` validates HWND liveness.
    if !unsafe { IsWindow(Some(hwnd)) }.as_bool() {
        return Err(DriverError::UipiElevatedWindow(format!(
            "ancestor window {} is inaccessible or no longer exists",
            format_hwnd(hwnd)
        )));
    }
    let mut pid = 0u32;
    // SAFETY: `GetWindowThreadProcessId` writes owning PID.
    unsafe {
        let _ = GetWindowThreadProcessId(hwnd, Some(&raw mut pid));
    }
    if pid == 0 {
        return Err(DriverError::UipiElevatedWindow(format!(
            "ancestor window {} has no accessible owning PID",
            format_hwnd(hwnd)
        )));
    }
    let sec = inspect_process_security(pid);
    let title = read_window_title(hwnd);
    let class_name = read_window_class(hwnd);
    let bounds = read_window_bounds(hwnd).unwrap_or(WindowBounds {
        x: 0,
        y: 0,
        width: 0,
        height: 0,
    });
    let verdict = match_sensitive_window(&sec.exe_name, &sec.exe_path, &title, &class_name);
    let blacklisted = !matches!(verdict, BlacklistVerdict::Allowed);
    Ok(WindowMeta {
        hwnd: format_hwnd(hwnd),
        pid,
        exe_name: sec.exe_name.clone(),
        process_name: sec.exe_name,
        exe_path: sec.exe_path,
        title,
        class_name,
        is_elevated: sec.is_elevated,
        blacklisted,
        is_foreground: None,
        bounds,
    })
}

/// Checks the current foreground window (and its `GA_ROOT` / `GA_ROOTOWNER` ancestors)
/// for locked-session, blacklist, or UIPI elevation.
pub fn ensure_foreground_not_sensitive() -> DriverResult<()> {
    // SAFETY: `GetForegroundWindow` takes no pointers and returns a transient `HWND` or null.
    let fg = unsafe { GetForegroundWindow() };
    if fg.is_invalid() {
        return Ok(());
    }
    // SAFETY: `IsWindow` validates whether `fg` is still live.
    if !unsafe { IsWindow(Some(fg)) }.as_bool() {
        return Ok(());
    }
    let mut fg_pid = 0u32;
    // SAFETY: Writes owning PID of `fg`.
    unsafe {
        let _ = GetWindowThreadProcessId(fg, Some(&raw mut fg_pid));
    }
    if fg_pid == 0 {
        return Err(DriverError::UipiElevatedWindow(format!(
            "foreground window {} has no accessible owning PID",
            format_hwnd(fg)
        )));
    }
    let fg_meta = inspect_window_summary(fg)?;
    let ancestor_metas: Vec<DriverResult<WindowMeta>> = distinct_ancestors(fg)
        .into_iter()
        .map(inspect_window_summary)
        .collect();
    ensure_window_chain_allowed(&fg_meta, &ancestor_metas)
}

/// Detects locked screen or UAC/Winlogon secure desktop without false-triggering in Session-0 CI.
pub fn ensure_desktop_unlocked() -> DriverResult<()> {
    // 1. Check active foreground window process if visible in this session.
    // SAFETY: `GetForegroundWindow` takes no pointers and returns a transient `HWND` or null.
    let fg = unsafe { GetForegroundWindow() };
    if !fg.is_invalid() {
        let mut fg_pid = 0u32;
        // SAFETY: Reading PID for live foreground HWND.
        unsafe {
            let _ = GetWindowThreadProcessId(fg, Some(&raw mut fg_pid));
        }
        if fg_pid != 0 {
            let sec = inspect_process_security(fg_pid);
            let title = read_window_title(fg);
            let class_name = read_window_class(fg);
            if let BlacklistVerdict::LockedSession(reason) =
                match_sensitive_window(&sec.exe_name, &sec.exe_path, &title, &class_name)
            {
                return Err(DriverError::LockedSession(reason));
            }
        }
    }

    // 2. Check the current input desktop name.
    // SAFETY: `OpenInputDesktop` returns an `HDESK` owned by this scope or fails.
    let desk_res = unsafe {
        OpenInputDesktop(
            DESKTOP_CONTROL_FLAGS(0),
            false,
            DESKTOP_ACCESS_FLAGS(DESKTOP_READOBJECTS.0),
        )
    };

    match desk_res {
        Ok(hdesk) => {
            let _guard = OwnedDesktop(hdesk);
            if let Some(name) = query_desktop_name(hdesk) {
                let lower = name.to_ascii_lowercase();
                if lower == "winlogon" || lower == "screen-saver" || lower == "disconnect" {
                    return Err(DriverError::LockedSession(format!(
                        "input desktop '{name}' is locked or secure"
                    )));
                }
            }
        }
        Err(_) => {
            // SAFETY: `GetLastError` retrieves the thread error from the failed `OpenInputDesktop`.
            let last_err = unsafe { GetLastError() };
            if last_err == ERROR_ACCESS_DENIED && current_session_id() > 0 {
                return Err(DriverError::LockedSession(
                    "secure desktop (UAC/Winlogon) is currently active".to_owned(),
                ));
            }
        }
    }

    Ok(())
}

/// Verifies live HWND existence, `expected_pid`, desktop lock state, UIPI integrity,
/// and canonical hard blacklists immediately prior to inspect/capture/input.
pub fn verify_window(hwnd: HWND, expected_pid: u32) -> DriverResult<VerifiedWindow> {
    ensure_desktop_unlocked()?;

    // SAFETY: `IsWindow` validates whether the Win32 window handle currently refers to an existing window.
    if !unsafe { IsWindow(Some(hwnd)) }.as_bool() {
        return Err(DriverError::WindowChanged(format!(
            "window {} no longer exists",
            format_hwnd(hwnd)
        )));
    }

    let mut actual_pid = 0u32;
    // SAFETY: `GetWindowThreadProcessId` writes the owning PID to `actual_pid`.
    unsafe {
        let _ = GetWindowThreadProcessId(hwnd, Some(&raw mut actual_pid));
    }
    if actual_pid == 0 || actual_pid != expected_pid {
        return Err(DriverError::WindowChanged(format!(
            "window {} PID mismatch: expected {expected_pid}, actual {actual_pid}",
            format_hwnd(hwnd)
        )));
    }

    let raw_meta = read_window_meta_raw(hwnd, actual_pid)?;
    let ancestor_metas: Vec<DriverResult<WindowMeta>> = distinct_ancestors(hwnd)
        .into_iter()
        .map(inspect_window_summary)
        .collect();
    ensure_window_chain_allowed(&raw_meta, &ancestor_metas)?;

    let window_rect = read_window_bounds(hwnd)?;
    let client_rect_screen = read_client_screen_bounds(hwnd, &window_rect);
    // SAFETY: `IsIconic` queries minimized state of a valid HWND.
    let is_minimized = unsafe { IsIconic(hwnd) }.as_bool();

    Ok(VerifiedWindow {
        hwnd_raw: hwnd.0 as usize,
        meta: raw_meta,
        window_rect,
        client_rect_screen,
        is_minimized,
    })
}

/// Reads metadata for `hwnd` without asserting `expected_pid` or rejecting blacklisted targets
/// (used by `uia.get_window_meta` and `uia.list_windows`; masks title if blacklisted).
pub fn inspect_window_meta(hwnd: HWND, mask_blacklisted_title: bool) -> DriverResult<WindowMeta> {
    // SAFETY: `IsWindow` validates HWND liveness.
    if !unsafe { IsWindow(Some(hwnd)) }.as_bool() {
        return Err(DriverError::WindowStale(format!(
            "window {} no longer exists",
            format_hwnd(hwnd)
        )));
    }

    let mut pid = 0u32;
    // SAFETY: `GetWindowThreadProcessId` writes owning PID.
    unsafe {
        let _ = GetWindowThreadProcessId(hwnd, Some(&raw mut pid));
    }
    if pid == 0 {
        return Err(DriverError::WindowStale(format!(
            "window {} has no owning PID",
            format_hwnd(hwnd)
        )));
    }

    let meta = read_window_meta_raw(hwnd, pid)?;
    let ancestor_metas: Vec<DriverResult<WindowMeta>> = distinct_ancestors(hwnd)
        .into_iter()
        .map(inspect_window_summary)
        .collect();
    Ok(apply_ancestor_security_to_meta(
        meta,
        &ancestor_metas,
        mask_blacklisted_title,
    ))
}

/// Enumerates visible (or all) top-level windows, masking blacklisted window titles.
/// In non-interactive/headless sessions without an attached Win32 desktop (`ERROR_INVALID_HANDLE`),
/// returns an empty list cleanly so `uia.list_windows` does not fail CI discovery.
pub fn enumerate_windows(visible_only: bool) -> DriverResult<Vec<WindowMeta>> {
    match enumerate_windows_strict(visible_only) {
        Ok(list) => Ok(list),
        Err(DriverError::Internal(msg))
            if msg.contains("0x80070006") || msg.contains("invalid") =>
        {
            tracing::warn!(reason = %msg, "window enumeration unavailable in headless desktop context");
            Ok(Vec::new())
        }
        Err(err) => Err(err),
    }
}

/// Strictly enumerates top-level windows on the active input desktop, failing closed if the desktop
/// is locked or cannot be enumerated (used by `ensure_region_safe`).
pub fn enumerate_windows_strict(visible_only: bool) -> DriverResult<Vec<WindowMeta>> {
    struct EnumState {
        visible_only: bool,
        windows: Vec<WindowMeta>,
    }

    unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        // SAFETY: `lparam` points to `EnumState` pinned on `enumerate_windows_strict`'s stack frame.
        let state = unsafe { &mut *(lparam.0 as *mut EnumState) };
        if state.visible_only {
            // SAFETY: `IsWindowVisible` checks visibility for a valid `HWND`.
            if !unsafe { IsWindowVisible(hwnd) }.as_bool() {
                return BOOL(1);
            }
        }
        let mut pid = 0u32;
        // SAFETY: Writes owning PID.
        unsafe {
            let _ = GetWindowThreadProcessId(hwnd, Some(&raw mut pid));
        }
        if pid == 0 {
            return BOOL(1);
        }

        if let Ok(mut meta) = read_window_meta_raw(hwnd, pid) {
            if state.visible_only && meta.bounds.width <= 0 && meta.bounds.height <= 0 {
                return BOOL(1);
            }
            if meta.blacklisted {
                meta.title = "[BLACKLISTED]".to_owned();
            }
            state.windows.push(meta);
        }
        BOOL(1)
    }

    let mut state = EnumState {
        visible_only,
        windows: Vec::new(),
    };
    let ptr = (&raw mut state) as isize;

    // Prefer `OpenInputDesktop` + `EnumDesktopWindows` so worker threads with no attached
    // Win32 message queue still enumerate the active interactive desktop reliably.
    // SAFETY: `OpenInputDesktop` returns an owned `HDESK` guarded by `OwnedDesktop`.
    let desk_res = unsafe {
        OpenInputDesktop(
            DESKTOP_CONTROL_FLAGS(0),
            false,
            DESKTOP_ACCESS_FLAGS(DESKTOP_READOBJECTS.0 | DESKTOP_ENUMERATE.0),
        )
    };

    match desk_res {
        Ok(hdesk) => {
            let _guard = OwnedDesktop(hdesk);
            if let Some(name) = query_desktop_name(hdesk) {
                let lower = name.to_ascii_lowercase();
                if lower == "winlogon" || lower == "screen-saver" || lower == "disconnect" {
                    return Err(DriverError::LockedSession(format!(
                        "input desktop '{name}' is locked or secure"
                    )));
                }
            }
            // SAFETY: `hdesk` is an open input desktop handle and `enum_proc` borrows `state` synchronously.
            unsafe {
                EnumDesktopWindows(Some(hdesk), Some(enum_proc), LPARAM(ptr)).map_err(|err| {
                    DriverError::Internal(format!("EnumDesktopWindows failed: {err}"))
                })?;
            }
            return Ok(state.windows);
        }
        Err(_) => {
            // SAFETY: `GetLastError` retrieves failure reason for `OpenInputDesktop`.
            let last_err = unsafe { GetLastError() };
            if last_err == ERROR_ACCESS_DENIED && current_session_id() > 0 {
                return Err(DriverError::LockedSession(
                    "secure desktop (UAC/Winlogon) is currently active".to_owned(),
                ));
            }
        }
    }

    // Fallback to thread desktop `EnumWindows` (e.g., if `OpenInputDesktop` lacks permission).
    // SAFETY: `enum_proc` only borrows `state` synchronously before `EnumWindows` returns.
    unsafe {
        EnumWindows(Some(enum_proc), LPARAM(ptr))
            .map_err(|err| DriverError::Internal(format!("EnumWindows failed: {err}")))?;
    }
    Ok(state.windows)
}

/// Ensures that a full-screen/region rectangle contains no visible overlapping sensitive/elevated windows.
pub fn ensure_region_safe(region: &WindowBounds) -> DriverResult<()> {
    ensure_desktop_unlocked()?;
    let visible = enumerate_windows_strict(true)?;
    validate_no_sensitive_overlap(region, &visible)
}

fn read_window_meta_raw(hwnd: HWND, pid: u32) -> DriverResult<WindowMeta> {
    let sec = inspect_process_security(pid);
    let title = read_window_title(hwnd);
    let class_name = read_window_class(hwnd);
    let bounds = read_window_bounds(hwnd)?;
    // SAFETY: `GetForegroundWindow` returns transient foreground HWND.
    let fg = unsafe { GetForegroundWindow() };
    let is_foreground = Some(fg == hwnd);

    let verdict = match_sensitive_window(&sec.exe_name, &sec.exe_path, &title, &class_name);
    let blacklisted = !matches!(verdict, BlacklistVerdict::Allowed);

    Ok(WindowMeta {
        hwnd: format_hwnd(hwnd),
        pid,
        exe_name: sec.exe_name.clone(),
        process_name: sec.exe_name,
        exe_path: sec.exe_path,
        title,
        class_name,
        is_elevated: sec.is_elevated,
        blacklisted,
        is_foreground,
        bounds,
    })
}

struct ProcessSecurityInfo {
    exe_name: String,
    exe_path: String,
    is_elevated: bool,
}

fn inspect_process_security(pid: u32) -> ProcessSecurityInfo {
    // SAFETY: Opening process with `PROCESS_QUERY_LIMITED_INFORMATION` only; handle closed on drop.
    let proc_handle = match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
        Ok(h) => OwnedHandle(h),
        Err(_) => {
            // Fail closed: inability to inspect a live non-zero OS process is treated as elevated/protected.
            return ProcessSecurityInfo {
                exe_name: String::new(),
                exe_path: String::new(),
                is_elevated: true,
            };
        }
    };

    let exe_path = query_process_image_path(proc_handle.0);
    let exe_name = Path::new(&exe_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_owned();

    let is_elevated = is_process_elevated_or_higher_integrity(proc_handle.0);

    ProcessSecurityInfo {
        exe_name,
        exe_path,
        is_elevated,
    }
}

fn query_process_image_path(proc_handle: HANDLE) -> String {
    let mut buf = vec![0u16; 1024];
    let mut len = u32::try_from(buf.len()).unwrap_or(1024);
    // SAFETY: `buf` is a writable UTF-16 buffer of `len` elements.
    let ok = unsafe {
        QueryFullProcessImageNameW(
            proc_handle,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &raw mut len,
        )
    };
    if ok.is_ok() && (len as usize) <= buf.len() {
        String::from_utf16_lossy(&buf[..len as usize])
    } else {
        String::new()
    }
}

fn is_process_elevated_or_higher_integrity(target_proc: HANDLE) -> bool {
    let mut raw_token = HANDLE::default();
    // SAFETY: `OpenProcessToken` writes a handle owned and closed via `OwnedHandle`.
    if unsafe { OpenProcessToken(target_proc, TOKEN_QUERY, &raw mut raw_token) }.is_err() {
        return true;
    }
    let target_token = OwnedHandle(raw_token);

    let mut elevation = TOKEN_ELEVATION::default();
    let mut returned = 0u32;
    let elev_size = u32::try_from(std::mem::size_of::<TOKEN_ELEVATION>()).unwrap_or(4);
    // SAFETY: `elevation` buffer matches `elev_size`.
    let got_elev = unsafe {
        GetTokenInformation(
            target_token.0,
            TokenElevation,
            Some((&raw mut elevation).cast::<c_void>()),
            elev_size,
            &raw mut returned,
        )
    };
    if got_elev.is_ok() && elevation.TokenIsElevated != 0 {
        return true;
    }

    let self_integrity =
        query_current_process_integrity_rid().unwrap_or(SECURITY_MANDATORY_MEDIUM_RID_VAL);
    let Some(target_integrity) = query_token_integrity_rid(target_token.0) else {
        return true;
    };

    target_integrity > self_integrity || target_integrity > SECURITY_MANDATORY_MEDIUM_RID_VAL
}

fn query_current_process_integrity_rid() -> Option<u32> {
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle that requires no closing.
    let current = unsafe { GetCurrentProcess() };
    let mut raw_token = HANDLE::default();
    // SAFETY: Opening current process token for `TOKEN_QUERY`; closed on drop.
    unsafe { OpenProcessToken(current, TOKEN_QUERY, &raw mut raw_token) }.ok()?;
    let guard = OwnedHandle(raw_token);
    query_token_integrity_rid(guard.0)
}

fn query_token_integrity_rid(token: HANDLE) -> Option<u32> {
    let mut needed = 0u32;
    // SAFETY: First call queries required buffer size.
    let _ = unsafe { GetTokenInformation(token, TokenIntegrityLevel, None, 0, &raw mut needed) };
    if needed < u32::try_from(std::mem::size_of::<TOKEN_MANDATORY_LABEL>()).ok()? {
        return None;
    }

    let word_size = std::mem::size_of::<usize>();
    let word_count = (needed as usize).div_ceil(word_size);
    let mut buf = vec![0usize; word_count];
    let buf_bytes = u32::try_from(buf.len().checked_mul(word_size)?).ok()?;
    // SAFETY: `buf` is `usize`-aligned and sized to at least `needed` bytes for `TokenIntegrityLevel`.
    unsafe {
        GetTokenInformation(
            token,
            TokenIntegrityLevel,
            Some(buf.as_mut_ptr().cast::<c_void>()),
            buf_bytes,
            &raw mut needed,
        )
    }
    .ok()?;

    parse_token_mandatory_label_rid(&buf)
}

fn parse_token_mandatory_label_rid(buf: &[usize]) -> Option<u32> {
    let byte_len = buf.len().checked_mul(std::mem::size_of::<usize>())?;
    if byte_len < std::mem::size_of::<TOKEN_MANDATORY_LABEL>() {
        return None;
    }
    // SAFETY: `buf` is `usize`-aligned (`>= align_of::<TOKEN_MANDATORY_LABEL>()`) and
    // `byte_len >= size_of::<TOKEN_MANDATORY_LABEL>()`.
    let label = unsafe { &*(buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()) };
    let sid = label.Label.Sid;
    if sid.is_invalid() {
        return None;
    }
    // SAFETY: Valid `PSID` returned inside `buf` by `GetTokenInformation`.
    let sub_auth_count_ptr = unsafe { GetSidSubAuthorityCount(sid) };
    if sub_auth_count_ptr.is_null() {
        return None;
    }
    // SAFETY: Valid non-null count pointer into SID.
    let count = u32::from(unsafe { *sub_auth_count_ptr });
    if count == 0 {
        return None;
    }
    // SAFETY: `count - 1` is strictly within SID subauthority bounds.
    let rid_ptr = unsafe { GetSidSubAuthority(sid, count - 1) };
    if rid_ptr.is_null() {
        return None;
    }
    // SAFETY: Valid non-null subauthority RID pointer.
    Some(unsafe { *rid_ptr })
}

fn current_session_id() -> u32 {
    let pid = std::process::id();
    let mut session = 0u32;
    // SAFETY: `ProcessIdToSessionId` writes session id for `pid`.
    if unsafe { ProcessIdToSessionId(pid, &raw mut session) }.is_ok() {
        session
    } else {
        0
    }
}

fn query_desktop_name(hdesk: HDESK) -> Option<String> {
    let mut needed = 0u32;
    // SAFETY: Querying byte size for `UOI_NAME`.
    let _ = unsafe {
        GetUserObjectInformationW(HANDLE(hdesk.0), UOI_NAME, None, 0, Some(&raw mut needed))
    };
    if needed == 0 || needed > 4096 {
        return None;
    }
    let mut bytes = vec![0u8; needed as usize];
    // SAFETY: `bytes` length matches `needed` for `UOI_NAME`.
    unsafe {
        GetUserObjectInformationW(
            HANDLE(hdesk.0),
            UOI_NAME,
            Some(bytes.as_mut_ptr().cast::<c_void>()),
            needed,
            Some(&raw mut needed),
        )
    }
    .ok()?;

    let word_count = bytes.len() / 2;
    let words: Vec<u16> = bytes[..word_count * 2]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|&w| w != 0)
        .collect();
    Some(String::from_utf16_lossy(&words))
}

fn read_window_title(hwnd: HWND) -> String {
    // SAFETY: `GetWindowTextLengthW` takes a valid `HWND`.
    let len = unsafe { GetWindowTextLengthW(hwnd) };
    if len <= 0 {
        return String::new();
    }
    let cap = usize::try_from(len)
        .unwrap_or(0)
        .saturating_add(1)
        .min(2048);
    let mut buf = vec![0u16; cap];
    // SAFETY: `buf` is mutable UTF-16 storage of length `cap`.
    let copied = unsafe { GetWindowTextW(hwnd, &mut buf) };
    if copied <= 0 {
        String::new()
    } else {
        let count = usize::try_from(copied).unwrap_or(0).min(buf.len());
        String::from_utf16_lossy(&buf[..count])
    }
}

fn read_window_class(hwnd: HWND) -> String {
    let mut buf = vec![0u16; 256];
    // SAFETY: `buf` is a 256-unit UTF-16 slice.
    let copied = unsafe { GetClassNameW(hwnd, &mut buf) };
    if copied <= 0 {
        String::new()
    } else {
        let count = usize::try_from(copied).unwrap_or(0).min(buf.len());
        String::from_utf16_lossy(&buf[..count])
    }
}

fn read_window_bounds(hwnd: HWND) -> DriverResult<WindowBounds> {
    let mut rect = RECT::default();
    // SAFETY: `rect` is valid stack storage for `GetWindowRect`.
    unsafe { GetWindowRect(hwnd, &raw mut rect) }
        .map_err(|err| DriverError::WindowStale(format!("GetWindowRect failed: {err}")))?;
    Ok(WindowBounds {
        x: rect.left,
        y: rect.top,
        width: rect.right.saturating_sub(rect.left),
        height: rect.bottom.saturating_sub(rect.top),
    })
}

fn read_client_screen_bounds(hwnd: HWND, fallback: &WindowBounds) -> WindowBounds {
    let mut crect = RECT::default();
    // SAFETY: `crect` is stack-allocated `RECT`.
    if unsafe { GetClientRect(hwnd, &raw mut crect) }.is_err() {
        return fallback.clone();
    }
    let mut origin = POINT {
        x: crect.left,
        y: crect.top,
    };
    // SAFETY: Translates client `(0, 0)` to screen coordinates.
    if !unsafe { ClientToScreen(hwnd, &raw mut origin) }.as_bool() {
        return fallback.clone();
    }
    let width = crect.right.saturating_sub(crect.left);
    let height = crect.bottom.saturating_sub(crect.top);
    if width <= 0 || height <= 0 {
        return fallback.clone();
    }
    WindowBounds {
        x: origin.x,
        y: origin.y,
        width,
        height,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_meta(
        exe_name: &str,
        title: &str,
        is_elevated: bool,
        blacklisted: bool,
    ) -> WindowMeta {
        WindowMeta {
            hwnd: "0x100".to_owned(),
            pid: 4242,
            exe_name: exe_name.to_owned(),
            process_name: exe_name.to_owned(),
            exe_path: format!("C:\\Apps\\{exe_name}"),
            title: title.to_owned(),
            class_name: "TestWindowClass".to_owned(),
            is_elevated,
            blacklisted,
            is_foreground: Some(false),
            bounds: WindowBounds {
                x: 10,
                y: 10,
                width: 400,
                height: 300,
            },
        }
    }

    #[test]
    fn blacklist_matches_password_managers_and_os_security_case_insensitively() {
        for exe in [
            "1Password.exe",
            "Bitwarden.exe",
            "KeePass.exe",
            "KeePassXC.exe",
            "Dashlane.exe",
            "ProtonPass.exe",
            "LastPass.exe",
            "consent.exe",
            "CredentialUIBroker.exe",
            "SecHealthUI.exe",
        ] {
            let verdict = match_sensitive_window(exe, "", "Generic Title", "SomeClass");
            assert!(
                matches!(verdict, BlacklistVerdict::BlacklistDenied(_)),
                "expected BLACKLIST_DENIED for {exe}, got {verdict:?}"
            );
        }

        assert!(matches!(
            match_sensitive_window("LogonUI.exe", "", "Windows Sign-in", ""),
            BlacklistVerdict::LockedSession(_)
        ));

        for title in [
            "Unlock Bitwarden Vault",
            "Proton Pass Browser Unlock",
            "User Account Control",
            "Windows Security",
            "Windows Defender Firewall",
            "Credential UI",
            "Enter network credentials",
        ] {
            let verdict = match_sensitive_window("app.exe", "", title, "");
            assert!(
                matches!(verdict, BlacklistVerdict::BlacklistDenied(_)),
                "expected BLACKLIST_DENIED for title {title:?}, got {verdict:?}"
            );
        }

        assert!(matches!(
            match_sensitive_window("svchost.exe", "", "Security", "Credential Dialog Xaml Host"),
            BlacklistVerdict::BlacklistDenied(_)
        ));

        assert_eq!(
            match_sensitive_window(
                "notepad.exe",
                "C:\\Windows\\System32\\notepad.exe",
                "Untitled - Notepad",
                "Notepad"
            ),
            BlacklistVerdict::Allowed
        );
    }

    #[test]
    fn ensure_meta_allowed_rejects_elevated_and_blacklisted() {
        let elevated = sample_meta(
            "powershell.exe",
            "Administrator: Windows PowerShell",
            true,
            false,
        );
        assert!(matches!(
            ensure_meta_allowed(&elevated),
            Err(DriverError::UipiElevatedWindow(_))
        ));

        let pw_mgr = sample_meta("1Password.exe", "Personal Vault", false, true);
        assert!(matches!(
            ensure_meta_allowed(&pw_mgr),
            Err(DriverError::BlacklistDenied(_))
        ));

        let safe = sample_meta("notepad.exe", "notes.txt - Notepad", false, false);
        assert!(ensure_meta_allowed(&safe).is_ok());
    }

    #[test]
    fn verify_window_rejects_bogus_hwnd_with_window_changed() {
        let fake_hwnd = parse_hwnd("0x7fffffff").expect("hex hwnd parses");
        let err = verify_window(fake_hwnd, 999_999).expect_err("non-existent HWND must fail");
        assert!(
            matches!(
                err,
                DriverError::WindowChanged(_) | DriverError::LockedSession(_)
            ),
            "unexpected error variant: {err:?}"
        );
    }

    #[test]
    fn parse_hwnd_rejects_invalid_inputs() {
        assert!(parse_hwnd("").is_err());
        assert!(parse_hwnd("0x0").is_err());
        assert!(parse_hwnd("0").is_err());
        assert!(parse_hwnd("0xZZZZ").is_err());
        assert!(parse_hwnd("-5").is_err());
        assert_eq!(parse_hwnd("0x2a").unwrap().0 as usize, 42);
        assert_eq!(parse_hwnd("42").unwrap().0 as usize, 42);
    }

    #[test]
    fn region_capture_rejects_overlapping_sensitive_windows() {
        let region = WindowBounds {
            x: 100,
            y: 100,
            width: 500,
            height: 400,
        };
        let mut hidden_far = sample_meta("Bitwarden.exe", "[BLACKLISTED]", false, true);
        hidden_far.bounds = WindowBounds {
            x: 800,
            y: 800,
            width: 300,
            height: 300,
        };
        assert!(validate_no_sensitive_overlap(&region, &[hidden_far]).is_ok());

        let mut overlapping_pw = sample_meta("1Password.exe", "[BLACKLISTED]", false, true);
        overlapping_pw.bounds = WindowBounds {
            x: 200,
            y: 200,
            width: 300,
            height: 200,
        };
        assert!(matches!(
            validate_no_sensitive_overlap(&region, &[overlapping_pw]),
            Err(DriverError::BlacklistDenied(_))
        ));

        let mut overlapping_elev = sample_meta("cmd.exe", "Admin CMD", true, false);
        overlapping_elev.bounds = WindowBounds {
            x: 50,
            y: 50,
            width: 200,
            height: 200,
        };
        assert!(matches!(
            validate_no_sensitive_overlap(&region, &[overlapping_elev]),
            Err(DriverError::UipiElevatedWindow(_))
        ));
    }

    #[test]
    fn child_window_with_sensitive_or_inaccessible_ancestor_fails_closed() {
        let benign_child = sample_meta("webview2.exe", "Child Pane", false, false);

        // Clean root ancestor passes.
        let benign_root = sample_meta("notepad.exe", "notes.txt - Notepad", false, false);
        assert!(ensure_window_chain_allowed(&benign_child, &[Ok(benign_root)]).is_ok());

        // Blacklisted GA_ROOT / GA_ROOTOWNER ancestor fails closed with BLACKLIST_DENIED.
        let blacklisted_root = sample_meta("1Password.exe", "Vault Unlock", false, true);
        assert!(matches!(
            ensure_window_chain_allowed(&benign_child, &[Ok(blacklisted_root.clone())]),
            Err(DriverError::BlacklistDenied(_))
        ));

        // Elevated GA_ROOT / GA_ROOTOWNER ancestor fails closed with UIPI_ELEVATED_WINDOW.
        let elevated_owner = sample_meta("powershell.exe", "Admin Shell", true, false);
        assert!(matches!(
            ensure_window_chain_allowed(&benign_child, &[Ok(elevated_owner.clone())]),
            Err(DriverError::UipiElevatedWindow(_))
        ));

        // Inaccessible ancestor fails closed with UIPI_ELEVATED_WINDOW.
        let inaccessible = Err(DriverError::WindowStale("inaccessible".to_owned()));
        assert!(matches!(
            ensure_window_chain_allowed(&benign_child, &[inaccessible]),
            Err(DriverError::UipiElevatedWindow(_))
        ));

        // Metadata inspection propagates ancestor flags and masks blacklisted titles.
        let merged_bl =
            apply_ancestor_security_to_meta(benign_child.clone(), &[Ok(blacklisted_root)], true);
        assert!(merged_bl.blacklisted);
        assert_eq!(merged_bl.title, "[BLACKLISTED]");

        let merged_elev =
            apply_ancestor_security_to_meta(benign_child, &[Ok(elevated_owner)], true);
        assert!(merged_elev.is_elevated);
    }

    #[test]
    fn aligned_token_mandatory_label_parsing_succeeds_for_current_process() {
        assert!(parse_token_mandatory_label_rid(&[]).is_none());
        let rid = query_current_process_integrity_rid()
            .expect("current process integrity RID should parse from aligned buffer");
        assert!(rid >= 0x1000);
    }
}
