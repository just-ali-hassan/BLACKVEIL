//! Windows UI Automation (`IUIAutomation`) backend on a dedicated COM STA worker thread.
//!
//! Architecture & safety invariants:
//! - COM is initialized once as `COINIT_APARTMENTTHREADED` on `bv-uia-sta` and
//!   uninitialized cleanly on shutdown (zero apartment leaks, zero NDJSON I/O blocking).
//! - Every `inspect_tree` and `invoke_pattern` call runs `window_guard::verify_window`
//!   before touching UIA elements (`UIPI_ELEVATED_WINDOW`, `BLACKLIST_DENIED`,
//!   `LOCKED_SESSION`, `WINDOW_CHANGED`).
//! - `IsPassword == true` controls NEVER expose values and reject `invoke_pattern`
//!   with `BLACKLIST_DENIED`.
//! - SafeArray handles returned by `GetRuntimeId()` are managed via RAII `OwnedSafeArray`.

use std::ffi::c_void;
use std::mem::ManuallyDrop;
use std::sync::Mutex;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use blackveil_driver_common::error::{DriverError, DriverResult};
use blackveil_driver_common::rpc::{
    GetWindowMetaParams, InspectTreeParams, InspectTreeResult, InvokePatternParams,
    ListWindowsParams, ListWindowsResult, OkResult, UiaNode, UiaPattern, WindowBounds, WindowMeta,
};
use blackveil_driver_common::traits::UiAutomationBackend;
use blackveil_driver_common::{
    DEFAULT_UIA_TIMEOUT_MS, MAX_INPUT_TEXT_LEN, MAX_UIA_DEPTH, MAX_UIA_NODES, MAX_UIA_TIMEOUT_MS,
};
use crossbeam_channel::{Sender, bounded};
use tracing::warn;
use windows::Win32::Foundation::RPC_E_CHANGED_MODE;
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
    CoUninitialize, SAFEARRAY,
};
use windows::Win32::System::Ole::{
    SafeArrayCreateVector, SafeArrayDestroy, SafeArrayGetElement, SafeArrayGetLBound,
    SafeArrayGetUBound, SafeArrayPutElement,
};
use windows::Win32::System::Variant::{VARIANT, VARIANT_0_0, VARIANT_0_0_0, VT_ARRAY, VT_I4};
use windows::Win32::UI::Accessibility::{
    CUIAutomation, IUIAutomation, IUIAutomationElement, IUIAutomationInvokePattern,
    IUIAutomationScrollPattern, IUIAutomationSelectionItemPattern, IUIAutomationTogglePattern,
    IUIAutomationTreeWalker, IUIAutomationValuePattern, ScrollAmount_NoAmount,
    ScrollAmount_SmallIncrement, TreeScope_Subtree, UIA_ButtonControlTypeId, UIA_CONTROLTYPE_ID,
    UIA_CheckBoxControlTypeId, UIA_ComboBoxControlTypeId, UIA_DocumentControlTypeId,
    UIA_EditControlTypeId, UIA_HyperlinkControlTypeId, UIA_ImageControlTypeId, UIA_InvokePatternId,
    UIA_ListControlTypeId, UIA_ListItemControlTypeId, UIA_MenuBarControlTypeId,
    UIA_MenuControlTypeId, UIA_MenuItemControlTypeId, UIA_PaneControlTypeId,
    UIA_RadioButtonControlTypeId, UIA_RuntimeIdPropertyId, UIA_ScrollBarControlTypeId,
    UIA_ScrollPatternId, UIA_SelectionItemPatternId, UIA_SliderControlTypeId, UIA_TabControlTypeId,
    UIA_TabItemControlTypeId, UIA_TableControlTypeId, UIA_TextControlTypeId, UIA_TogglePatternId,
    UIA_ToolBarControlTypeId, UIA_TreeControlTypeId, UIA_TreeItemControlTypeId, UIA_ValuePatternId,
    UIA_WindowControlTypeId,
};
use windows::core::{BOOL, BSTR};

use crate::window_guard;

const MAX_VALUE_PREVIEW_CHARS: usize = 512;

struct OwnedSafeArray(*mut SAFEARRAY);

impl Drop for OwnedSafeArray {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was returned by UIA/OLE `SafeArray*` and is destroyed once.
            unsafe {
                let _ = SafeArrayDestroy(self.0);
            }
        }
    }
}

struct ComGuard {
    should_uninit: bool,
}

impl ComGuard {
    fn init(coinit: COINIT, worker_name: &str) -> Self {
        // SAFETY: Initializes COM apartment once on this OS thread; paired with `CoUninitialize` on Drop.
        let com_hr = unsafe { CoInitializeEx(None, coinit) };
        let should_uninit = com_hr.is_ok();
        if com_hr.is_err() && com_hr != RPC_E_CHANGED_MODE {
            warn!(hr = ?com_hr, worker = worker_name, "CoInitializeEx failed");
        }
        Self { should_uninit }
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            // SAFETY: Matches successful `CoInitializeEx` on this same thread;
            // COM interface handles declared after `ComGuard` drop first even on panic unwind.
            unsafe { CoUninitialize() };
        }
    }
}

enum UiaCommand {
    InspectTree {
        params: InspectTreeParams,
        reply: Sender<DriverResult<InspectTreeResult>>,
    },
    InvokePattern {
        params: InvokePatternParams,
        reply: Sender<DriverResult<OkResult>>,
    },
    Shutdown,
}

/// Dedicated COM STA UI Automation backend.
pub struct WindowsUiAutomationBackend {
    cmd_tx: Sender<UiaCommand>,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl WindowsUiAutomationBackend {
    /// Spawns the dedicated `bv-uia-sta` thread running `COINIT_APARTMENTTHREADED`.
    pub fn start() -> DriverResult<Self> {
        let (cmd_tx, cmd_rx) = bounded::<UiaCommand>(16);

        let handle = thread::Builder::new()
            .name("bv-uia-sta".to_owned())
            .spawn(move || {
                // `_com_guard` MUST be declared before `automation` so `automation` drops before
                // `CoUninitialize()` runs (including during panic unwind).
                let _com_guard = ComGuard::init(COINIT_APARTMENTTHREADED, "bv-uia-sta");

                // SAFETY: Creating `CUIAutomation` inside this thread's STA apartment.
                let automation: Result<IUIAutomation, _> =
                    unsafe { CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER) };
                if let Err(ref err) = automation {
                    warn!(error = %err, "failed to create CUIAutomation instance");
                }

                while let Ok(cmd) = cmd_rx.recv() {
                    match cmd {
                        UiaCommand::InspectTree { params, reply } => {
                            let res = match &automation {
                                Ok(uia) => inspect_tree_in_sta(uia, &params),
                                Err(err) => Err(DriverError::Internal(format!(
                                    "CUIAutomation unavailable: {err}"
                                ))),
                            };
                            let _ = reply.send(res);
                        }
                        UiaCommand::InvokePattern { params, reply } => {
                            let res = match &automation {
                                Ok(uia) => invoke_pattern_in_sta(uia, &params),
                                Err(err) => Err(DriverError::Internal(format!(
                                    "CUIAutomation unavailable: {err}"
                                ))),
                            };
                            let _ = reply.send(res);
                        }
                        UiaCommand::Shutdown => break,
                    }
                }
            })
            .map_err(|err| {
                DriverError::Internal(format!("failed to spawn UIA STA thread: {err}"))
            })?;

        Ok(Self {
            cmd_tx,
            handle: Mutex::new(Some(handle)),
        })
    }

    pub fn shutdown(&self) {
        let _ = self.cmd_tx.send(UiaCommand::Shutdown);
        if let Ok(mut guard) = self.handle.lock()
            && let Some(handle) = guard.take()
        {
            let _ = handle.join();
        }
    }
}

impl Drop for WindowsUiAutomationBackend {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl UiAutomationBackend for WindowsUiAutomationBackend {
    fn list_windows(&self, params: ListWindowsParams) -> DriverResult<ListWindowsResult> {
        let visible_only = params.visible_only.unwrap_or(true);
        let windows = window_guard::enumerate_windows(visible_only)?;
        Ok(ListWindowsResult { windows })
    }

    fn get_window_meta(&self, params: GetWindowMetaParams) -> DriverResult<WindowMeta> {
        let hwnd = window_guard::parse_hwnd(&params.hwnd)?;
        window_guard::inspect_window_meta(hwnd, true)
    }

    fn inspect_tree(&self, params: InspectTreeParams) -> DriverResult<InspectTreeResult> {
        let _ = validate_inspect_params(&params)?;
        let wait_timeout = Duration::from_millis(
            params
                .timeout_ms
                .unwrap_or(DEFAULT_UIA_TIMEOUT_MS)
                .saturating_add(500),
        );

        let (reply_tx, reply_rx) = bounded(1);
        self.cmd_tx
            .send(UiaCommand::InspectTree {
                params,
                reply: reply_tx,
            })
            .map_err(|_| DriverError::Internal("UIA worker thread unavailable".to_owned()))?;

        reply_rx
            .recv_timeout(wait_timeout)
            .map_err(|_| DriverError::Internal("UIA inspect_tree worker timed out".to_owned()))?
    }

    fn invoke_pattern(&self, params: InvokePatternParams) -> DriverResult<OkResult> {
        validate_invoke_params(&params)?;
        let (reply_tx, reply_rx) = bounded(1);
        self.cmd_tx
            .send(UiaCommand::InvokePattern {
                params,
                reply: reply_tx,
            })
            .map_err(|_| DriverError::Internal("UIA worker thread unavailable".to_owned()))?;

        reply_rx
            .recv_timeout(Duration::from_millis(DEFAULT_UIA_TIMEOUT_MS + 500))
            .map_err(|_| DriverError::Internal("UIA invoke_pattern worker timed out".to_owned()))?
    }
}

/// Validates bounded `inspect_tree` parameters.
pub fn validate_inspect_params(params: &InspectTreeParams) -> DriverResult<(u32, u32, u64)> {
    let _ = window_guard::parse_hwnd(&params.hwnd)?;
    if params.expected_pid == 0 {
        return Err(DriverError::InvalidParams(
            "expected_pid must be positive".to_owned(),
        ));
    }
    let max_depth = params.max_depth.unwrap_or(MAX_UIA_DEPTH);
    if max_depth == 0 || max_depth > MAX_UIA_DEPTH {
        return Err(DriverError::InvalidParams(format!(
            "max_depth must be between 1 and {MAX_UIA_DEPTH}"
        )));
    }
    let max_nodes = params.max_nodes.unwrap_or(MAX_UIA_NODES);
    if max_nodes == 0 || max_nodes > MAX_UIA_NODES {
        return Err(DriverError::InvalidParams(format!(
            "max_nodes must be between 1 and {MAX_UIA_NODES}"
        )));
    }
    let timeout_ms = params.timeout_ms.unwrap_or(DEFAULT_UIA_TIMEOUT_MS);
    if !(100..=MAX_UIA_TIMEOUT_MS).contains(&timeout_ms) {
        return Err(DriverError::InvalidParams(format!(
            "timeout_ms must be between 100 and {MAX_UIA_TIMEOUT_MS}"
        )));
    }
    Ok((max_depth, max_nodes, timeout_ms))
}

/// Validates bounded `invoke_pattern` parameters.
pub fn validate_invoke_params(params: &InvokePatternParams) -> DriverResult<()> {
    let _ = window_guard::parse_hwnd(&params.hwnd)?;
    if params.expected_pid == 0 {
        return Err(DriverError::InvalidParams(
            "expected_pid must be positive".to_owned(),
        ));
    }
    if params.runtime_id.is_empty() || params.runtime_id.len() > 16 {
        return Err(DriverError::InvalidParams(
            "runtime_id must contain 1..=16 integers".to_owned(),
        ));
    }
    if let Some(ref val) = params.value
        && val.len() > MAX_INPUT_TEXT_LEN
    {
        return Err(DriverError::InvalidParams(format!(
            "value exceeds maximum length of {MAX_INPUT_TEXT_LEN} bytes"
        )));
    }
    if matches!(params.pattern, UiaPattern::Value) && params.value.is_none() {
        return Err(DriverError::InvalidParams(
            "Value pattern requires 'value' string".to_owned(),
        ));
    }
    Ok(())
}

/// Interprets a UIA `CurrentIsPassword()` result fail-closed:
/// any COM error is treated as password-protected (`true`).
#[must_use]
pub fn is_password_fail_closed(res: windows::core::Result<BOOL>) -> bool {
    match res {
        Ok(b) => b.as_bool(),
        Err(_) => true,
    }
}

/// Pure guard ensuring password controls (`IsPassword=true`) never expose or accept values.
pub fn guard_password_control(is_password: bool, op: &str) -> DriverResult<()> {
    if is_password {
        return Err(DriverError::BlacklistDenied(format!(
            "password control (IsPassword=true) is blocked for {op}"
        )));
    }
    Ok(())
}

fn inspect_tree_in_sta(
    uia: &IUIAutomation,
    params: &InspectTreeParams,
) -> DriverResult<InspectTreeResult> {
    let (max_depth, max_nodes, timeout_ms) = validate_inspect_params(params)?;
    let hwnd = window_guard::parse_hwnd(&params.hwnd)?;
    let verified = window_guard::verify_window(hwnd, params.expected_pid)?;

    // SAFETY: `uia` is a valid STA `IUIAutomation` object and `hwnd` was just verified live.
    let root = unsafe { uia.ElementFromHandle(verified.hwnd()) }.map_err(|err| {
        DriverError::WindowStale(format!(
            "ElementFromHandle failed for {}: {err}",
            verified.meta.hwnd
        ))
    })?;

    // SAFETY: Retrieving UIA control view walker on STA thread.
    let walker = unsafe { uia.ControlViewWalker() }.map_err(|err| {
        DriverError::Internal(format!("IUIAutomation::ControlViewWalker failed: {err}"))
    })?;

    let mut ctx = TreeWalkContext {
        walker,
        max_depth,
        max_nodes,
        visited_nodes: 0,
        truncated: false,
        deadline: Instant::now() + Duration::from_millis(timeout_ms),
    };

    let root_node = walk_element(&root, 0, &mut ctx)?;
    let nodes = root_node.into_iter().collect();

    Ok(InspectTreeResult {
        hwnd: verified.meta.hwnd,
        pid: verified.meta.pid,
        truncated: ctx.truncated,
        nodes,
    })
}

struct TreeWalkContext {
    walker: IUIAutomationTreeWalker,
    max_depth: u32,
    max_nodes: u32,
    visited_nodes: u32,
    truncated: bool,
    deadline: Instant,
}

fn walk_element(
    element: &IUIAutomationElement,
    depth: u32,
    ctx: &mut TreeWalkContext,
) -> DriverResult<Option<UiaNode>> {
    if ctx.visited_nodes >= ctx.max_nodes || Instant::now() >= ctx.deadline {
        ctx.truncated = true;
        return Ok(None);
    }
    ctx.visited_nodes += 1;

    let runtime_id = read_runtime_id(element).unwrap_or_default();
    // SAFETY: UIA property getters on a valid element inside STA.
    let control_type_id = unsafe { element.CurrentControlType() }.unwrap_or(UIA_CONTROLTYPE_ID(0));
    let control_type = control_type_name(control_type_id).to_owned();
    // SAFETY: `CurrentName` allocates a BSTR converted immediately.
    let name = unsafe { element.CurrentName() }
        .map(|b| b.to_string())
        .unwrap_or_default();
    // SAFETY: `CurrentAutomationId` returns BSTR.
    let automation_id = unsafe { element.CurrentAutomationId() }
        .ok()
        .map(|b| b.to_string())
        .filter(|s| !s.is_empty());
    // SAFETY: `CurrentIsEnabled` returns `BOOL`.
    let is_enabled = unsafe { element.CurrentIsEnabled() }
        .map(|b| b.as_bool())
        .unwrap_or(true);
    // SAFETY: `CurrentIsOffscreen` returns `BOOL`.
    let is_offscreen = unsafe { element.CurrentIsOffscreen() }
        .map(|b| b.as_bool())
        .unwrap_or(false);
    // SAFETY: `CurrentIsPassword` returns `BOOL`. Any COM error fails closed as password-protected.
    let is_password = is_password_fail_closed(unsafe { element.CurrentIsPassword() });
    // SAFETY: `CurrentBoundingRectangle` returns Win32 `RECT`.
    let bounds = unsafe { element.CurrentBoundingRectangle() }
        .map(|r| WindowBounds {
            x: r.left,
            y: r.top,
            width: r.right.saturating_sub(r.left),
            height: r.bottom.saturating_sub(r.top),
        })
        .unwrap_or(WindowBounds {
            x: 0,
            y: 0,
            width: 0,
            height: 0,
        });

    let mut patterns = Vec::new();
    let mut value: Option<String> = None;

    // SAFETY: Querying supported UIA pattern interfaces on valid element in STA.
    unsafe {
        if element
            .GetCurrentPatternAs::<IUIAutomationInvokePattern>(UIA_InvokePatternId)
            .is_ok()
        {
            patterns.push("Invoke".to_owned());
        }
        if element
            .GetCurrentPatternAs::<IUIAutomationTogglePattern>(UIA_TogglePatternId)
            .is_ok()
        {
            patterns.push("Toggle".to_owned());
        }
        if element
            .GetCurrentPatternAs::<IUIAutomationSelectionItemPattern>(UIA_SelectionItemPatternId)
            .is_ok()
        {
            patterns.push("SelectionItem".to_owned());
        }
        if let Ok(vp) = element.GetCurrentPatternAs::<IUIAutomationValuePattern>(UIA_ValuePatternId)
        {
            patterns.push("Value".to_owned());
            if !is_password && let Ok(val_bstr) = vp.CurrentValue() {
                let text = val_bstr.to_string();
                let clamped: String = text.chars().take(MAX_VALUE_PREVIEW_CHARS).collect();
                value = Some(clamped);
            }
        }
        if element
            .GetCurrentPatternAs::<IUIAutomationScrollPattern>(UIA_ScrollPatternId)
            .is_ok()
        {
            patterns.push("Scroll".to_owned());
        }
    }

    let mut children = Vec::new();
    // SAFETY: `GetFirstChildElement` / `GetNextSiblingElement` traverse control view safely.
    let first_child = unsafe { ctx.walker.GetFirstChildElement(element) }.ok();
    if let Some(mut child) = first_child {
        if depth >= ctx.max_depth {
            ctx.truncated = true;
        } else {
            loop {
                if ctx.visited_nodes >= ctx.max_nodes || Instant::now() >= ctx.deadline {
                    ctx.truncated = true;
                    break;
                }
                if let Some(child_node) = walk_element(&child, depth + 1, ctx)? {
                    children.push(child_node);
                }
                // SAFETY: Advance to next sibling control element.
                match unsafe { ctx.walker.GetNextSiblingElement(&child) } {
                    Ok(next) => child = next,
                    Err(_) => break,
                }
            }
        }
    }

    Ok(Some(UiaNode {
        runtime_id,
        role: control_type.clone(),
        control_type,
        name,
        automation_id,
        value,
        patterns,
        bounds,
        is_enabled,
        is_offscreen,
        children,
    }))
}

fn invoke_pattern_in_sta(
    uia: &IUIAutomation,
    params: &InvokePatternParams,
) -> DriverResult<OkResult> {
    validate_invoke_params(params)?;
    let hwnd = window_guard::parse_hwnd(&params.hwnd)?;
    let verified = window_guard::verify_window(hwnd, params.expected_pid)?;

    // SAFETY: Obtaining root UIA element for already-verified `HWND`.
    let root = unsafe { uia.ElementFromHandle(verified.hwnd()) }.map_err(|err| {
        DriverError::WindowStale(format!(
            "ElementFromHandle failed for {}: {err}",
            verified.meta.hwnd
        ))
    })?;

    let target = find_element_by_runtime_id(uia, &root, &params.runtime_id)?;

    // SECURITY: Reject password fields (and COM errors from `CurrentIsPassword`) fail-closed before touching patterns.
    // SAFETY: Queries `CurrentIsPassword` property on live STA element.
    let is_password = is_password_fail_closed(unsafe { target.CurrentIsPassword() });
    guard_password_control(is_password, "uia.invoke_pattern")?;

    // TOCTOU re-verify right before mutating/invoking UIA pattern.
    let _ = window_guard::verify_window(hwnd, params.expected_pid)?;

    // SAFETY: Executing requested UIA pattern on verified non-password, non-elevated element.
    unsafe {
        match params.pattern {
            UiaPattern::Invoke => {
                let pat = target
                    .GetCurrentPatternAs::<IUIAutomationInvokePattern>(UIA_InvokePatternId)
                    .map_err(|_| {
                        DriverError::PatternUnsupported(
                            "element does not support InvokePattern".to_owned(),
                        )
                    })?;
                pat.Invoke().map_err(|err| {
                    DriverError::ElementStale(format!("InvokePattern::Invoke failed: {err}"))
                })?;
            }
            UiaPattern::Toggle => {
                let pat = target
                    .GetCurrentPatternAs::<IUIAutomationTogglePattern>(UIA_TogglePatternId)
                    .map_err(|_| {
                        DriverError::PatternUnsupported(
                            "element does not support TogglePattern".to_owned(),
                        )
                    })?;
                pat.Toggle().map_err(|err| {
                    DriverError::ElementStale(format!("TogglePattern::Toggle failed: {err}"))
                })?;
            }
            UiaPattern::SelectionItem => {
                let pat = target
                    .GetCurrentPatternAs::<IUIAutomationSelectionItemPattern>(
                        UIA_SelectionItemPatternId,
                    )
                    .map_err(|_| {
                        DriverError::PatternUnsupported(
                            "element does not support SelectionItemPattern".to_owned(),
                        )
                    })?;
                pat.Select().map_err(|err| {
                    DriverError::ElementStale(format!("SelectionItemPattern::Select failed: {err}"))
                })?;
            }
            UiaPattern::Value => {
                let value_text = params.value.as_deref().ok_or_else(|| {
                    DriverError::InvalidParams("Value pattern requires value string".to_owned())
                })?;
                let pat = target
                    .GetCurrentPatternAs::<IUIAutomationValuePattern>(UIA_ValuePatternId)
                    .map_err(|_| {
                        DriverError::PatternUnsupported(
                            "element does not support ValuePattern".to_owned(),
                        )
                    })?;
                let bstr = BSTR::from(value_text);
                pat.SetValue(&bstr).map_err(|err| {
                    DriverError::ElementStale(format!("ValuePattern::SetValue failed: {err}"))
                })?;
            }
            UiaPattern::Scroll => {
                let pat = target
                    .GetCurrentPatternAs::<IUIAutomationScrollPattern>(UIA_ScrollPatternId)
                    .map_err(|_| {
                        DriverError::PatternUnsupported(
                            "element does not support ScrollPattern".to_owned(),
                        )
                    })?;
                pat.Scroll(ScrollAmount_NoAmount, ScrollAmount_SmallIncrement)
                    .map_err(|err| {
                        DriverError::ElementStale(format!("ScrollPattern::Scroll failed: {err}"))
                    })?;
            }
        }
    }

    Ok(OkResult::success())
}

fn find_element_by_runtime_id(
    uia: &IUIAutomation,
    root: &IUIAutomationElement,
    runtime_id: &[i32],
) -> DriverResult<IUIAutomationElement> {
    if read_runtime_id(root).as_deref() == Some(runtime_id) {
        return Ok(root.clone());
    }

    let len = u32::try_from(runtime_id.len())
        .map_err(|_| DriverError::InvalidParams("runtime_id too long".to_owned()))?;
    // SAFETY: Creating a 1D `VT_I4` SAFEARRAY owned by `OwnedSafeArray` for UIA property condition.
    let psa = unsafe { SafeArrayCreateVector(VT_I4, 0, len) };
    if psa.is_null() {
        return Err(DriverError::Internal(
            "SafeArrayCreateVector failed".to_owned(),
        ));
    }
    let array_guard = OwnedSafeArray(psa);

    for (idx, val) in runtime_id.iter().enumerate() {
        let index = i32::try_from(idx)
            .map_err(|_| DriverError::InvalidParams("runtime_id index overflow".to_owned()))?;
        let mut item = *val;
        // SAFETY: Writing `i32` into valid `SafeArray` element index `0..len`.
        unsafe { SafeArrayPutElement(array_guard.0, &index, (&raw mut item).cast::<c_void>()) }
            .map_err(|err| DriverError::Internal(format!("SafeArrayPutElement failed: {err}")))?;
    }

    // Construct temporary VARIANT borrowing `array_guard.0` without freeing on Drop.
    let mut var = VARIANT::default();
    var.Anonymous.Anonymous = ManuallyDrop::new(VARIANT_0_0 {
        vt: VT_ARRAY | VT_I4,
        wReserved1: 0,
        wReserved2: 0,
        wReserved3: 0,
        Anonymous: VARIANT_0_0_0 {
            parray: array_guard.0,
        },
    });

    // SAFETY: `CreatePropertyCondition` inspects `var` synchronously while `array_guard` stays alive.
    let cond_res = unsafe { uia.CreatePropertyCondition(UIA_RuntimeIdPropertyId, &var) };

    // Prevent `VARIANT::drop` (`VariantClear`) from destroying `array_guard.0` before `cond_res` check.
    std::mem::forget(var);

    let cond = cond_res.map_err(|err| {
        DriverError::Internal(format!("CreatePropertyCondition(RuntimeId) failed: {err}"))
    })?;

    // SAFETY: Searching subtree for matching runtime_id.
    unsafe { root.FindFirst(TreeScope_Subtree, &cond) }.map_err(|_| {
        DriverError::ElementStale(format!(
            "no UIA element found matching runtime_id {runtime_id:?}"
        ))
    })
}

fn read_runtime_id(element: &IUIAutomationElement) -> Option<Vec<i32>> {
    // SAFETY: `GetRuntimeId` returns an owned `*mut SAFEARRAY` of `VT_I4`.
    let psa = unsafe { element.GetRuntimeId() }.ok()?;
    let guard = OwnedSafeArray(psa);
    // SAFETY: Querying array bounds of valid `SAFEARRAY`.
    let lbound = unsafe { SafeArrayGetLBound(guard.0, 1) }.ok()?;
    // SAFETY: Querying upper bound of valid `SAFEARRAY`.
    let ubound = unsafe { SafeArrayGetUBound(guard.0, 1) }.ok()?;
    if ubound < lbound {
        return Some(Vec::new());
    }
    let count = (ubound - lbound + 1).min(64);
    let mut out = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
    for idx in lbound..=(lbound + count - 1) {
        let mut val: i32 = 0;
        // SAFETY: `SafeArrayGetElement` reads a single `i32` at valid index `idx`.
        if unsafe { SafeArrayGetElement(guard.0, &idx, (&raw mut val).cast::<c_void>()) }.is_ok() {
            out.push(val);
        }
    }
    Some(out)
}

fn control_type_name(id: UIA_CONTROLTYPE_ID) -> &'static str {
    if id == UIA_ButtonControlTypeId {
        "Button"
    } else if id == UIA_CheckBoxControlTypeId {
        "CheckBox"
    } else if id == UIA_ComboBoxControlTypeId {
        "ComboBox"
    } else if id == UIA_DocumentControlTypeId {
        "Document"
    } else if id == UIA_EditControlTypeId {
        "Edit"
    } else if id == UIA_HyperlinkControlTypeId {
        "Hyperlink"
    } else if id == UIA_ImageControlTypeId {
        "Image"
    } else if id == UIA_ListControlTypeId {
        "List"
    } else if id == UIA_ListItemControlTypeId {
        "ListItem"
    } else if id == UIA_MenuControlTypeId {
        "Menu"
    } else if id == UIA_MenuBarControlTypeId {
        "MenuBar"
    } else if id == UIA_MenuItemControlTypeId {
        "MenuItem"
    } else if id == UIA_PaneControlTypeId {
        "Pane"
    } else if id == UIA_RadioButtonControlTypeId {
        "RadioButton"
    } else if id == UIA_ScrollBarControlTypeId {
        "ScrollBar"
    } else if id == UIA_SliderControlTypeId {
        "Slider"
    } else if id == UIA_TabControlTypeId {
        "Tab"
    } else if id == UIA_TabItemControlTypeId {
        "TabItem"
    } else if id == UIA_TableControlTypeId {
        "Table"
    } else if id == UIA_TextControlTypeId {
        "Text"
    } else if id == UIA_ToolBarControlTypeId {
        "ToolBar"
    } else if id == UIA_TreeControlTypeId {
        "Tree"
    } else if id == UIA_TreeItemControlTypeId {
        "TreeItem"
    } else if id == UIA_WindowControlTypeId {
        "Window"
    } else {
        "Custom"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_controls_fail_closed_with_blacklist_denied() {
        assert!(guard_password_control(false, "uia.inspect_tree").is_ok());
        assert!(matches!(
            guard_password_control(true, "uia.invoke_pattern"),
            Err(DriverError::BlacklistDenied(_))
        ));

        assert!(!is_password_fail_closed(Ok(BOOL(0))));
        assert!(is_password_fail_closed(Ok(BOOL(1))));
        let com_err = windows::core::Error::from_hresult(windows::core::HRESULT(-2_147_467_259));
        let is_pw = is_password_fail_closed(Err(com_err));
        assert!(is_pw);
        assert!(matches!(
            guard_password_control(is_pw, "uia.invoke_pattern"),
            Err(DriverError::BlacklistDenied(_))
        ));
    }

    #[test]
    fn validate_inspect_params_enforces_strict_bounds() {
        let too_deep = InspectTreeParams {
            hwnd: "0x10".to_owned(),
            expected_pid: 123,
            max_depth: Some(MAX_UIA_DEPTH + 1),
            max_nodes: None,
            timeout_ms: None,
        };
        assert!(matches!(
            validate_inspect_params(&too_deep),
            Err(DriverError::InvalidParams(_))
        ));

        let too_many_nodes = InspectTreeParams {
            hwnd: "0x10".to_owned(),
            expected_pid: 123,
            max_depth: None,
            max_nodes: Some(MAX_UIA_NODES + 1),
            timeout_ms: None,
        };
        assert!(matches!(
            validate_inspect_params(&too_many_nodes),
            Err(DriverError::InvalidParams(_))
        ));

        let too_long_timeout = InspectTreeParams {
            hwnd: "0x10".to_owned(),
            expected_pid: 123,
            max_depth: None,
            max_nodes: None,
            timeout_ms: Some(MAX_UIA_TIMEOUT_MS + 1),
        };
        assert!(matches!(
            validate_inspect_params(&too_long_timeout),
            Err(DriverError::InvalidParams(_))
        ));

        let valid = InspectTreeParams {
            hwnd: "0x10".to_owned(),
            expected_pid: 123,
            max_depth: Some(4),
            max_nodes: Some(200),
            timeout_ms: Some(2_000),
        };
        assert_eq!(validate_inspect_params(&valid).unwrap(), (4, 200, 2_000));
    }

    #[test]
    fn validate_invoke_params_enforces_text_len_and_value_requirements() {
        let over_limit = InvokePatternParams {
            hwnd: "0x10".to_owned(),
            expected_pid: 100,
            runtime_id: vec![42, 1],
            pattern: UiaPattern::Value,
            value: Some("a".repeat(MAX_INPUT_TEXT_LEN + 1)),
        };
        assert!(matches!(
            validate_invoke_params(&over_limit),
            Err(DriverError::InvalidParams(_))
        ));

        let missing_value = InvokePatternParams {
            hwnd: "0x10".to_owned(),
            expected_pid: 100,
            runtime_id: vec![42, 1],
            pattern: UiaPattern::Value,
            value: None,
        };
        assert!(matches!(
            validate_invoke_params(&missing_value),
            Err(DriverError::InvalidParams(_))
        ));
    }

    #[test]
    #[ignore = "requires interactive Windows desktop session"]
    fn live_list_windows_and_inspect_tree() {
        let backend = WindowsUiAutomationBackend::start().expect("UIA STA starts");
        let list = backend
            .list_windows(ListWindowsParams {
                visible_only: Some(true),
            })
            .expect("list_windows succeeds");
        assert!(!list.windows.is_empty());
        backend.shutdown();
    }
}
