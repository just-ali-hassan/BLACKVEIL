//! Window-scoped / overlap-guarded screen capture and local Windows.Media.Ocr backend.
//!
//! Security & resource invariants:
//! - Every GDI DC, bitmap, and `SelectObject` state uses RAII `Drop` guards (zero handle leaks).
//! - Window capture enforces `window_guard::verify_window`; region capture enforces
//!   `window_guard::ensure_region_safe` (zero overlapping blacklisted/elevated/locked windows).
//! - OCR executes strictly locally in-process on a dedicated COM MTA worker (`Windows.Media.Ocr`),
//!   making zero network calls.
//! - Ephemeral PNG writes refuse world-readable system temp dirs; callers must supply a dedicated
//!   owner-ACL `tmp_dir` (or set `BLACKVEIL_TMP_DIR`).

use std::ffi::c_void;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::windows::fs::MetadataExt;
use std::path::{Component, Path, PathBuf, Prefix};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::{self, JoinHandle};

use blackveil_driver_common::error::{DriverError, DriverResult};
use blackveil_driver_common::rpc::{
    CaptureWindowOcrParams, CaptureWindowOcrResult, CaptureWindowPngTmpParams,
    CaptureWindowPngTmpResult, OcrLine, ScreenCaptureOutput, ScreenCaptureParams,
    ScreenCaptureResult, ScreenOcrParams, WindowBounds,
};
use blackveil_driver_common::traits::{OcrBackend, ScreenCaptureBackend};
use blackveil_driver_common::{
    MAX_CAPTURE_DIMENSION, MAX_INLINE_CAPTURE_BYTES, MAX_TMP_CAPTURE_BYTES,
};
use crossbeam_channel::{Sender, bounded};
use tracing::warn;
use windows::Globalization::Language;
use windows::Graphics::Imaging::{
    BitmapAlphaMode, BitmapEncoder, BitmapPixelFormat, SoftwareBitmap,
};
use windows::Media::Ocr::OcrEngine;
use windows::Storage::Streams::{DataReader, DataWriter, InMemoryRandomAccessStream};
use windows::Win32::Foundation::{HWND, RPC_E_CHANGED_MODE};
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BitBlt, CreateCompatibleDC, CreateDIBSection,
    DIB_RGB_COLORS, DeleteDC, DeleteObject, GetDC, HDC, HGDIOBJ, ReleaseDC, SRCCOPY, SelectObject,
};
use windows::Win32::Storage::Xps::{PRINT_WINDOW_FLAGS, PrintWindow};

const PW_RENDERFULLCONTENT_FLAG: PRINT_WINDOW_FLAGS = PRINT_WINDOW_FLAGS(2u32);
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
use windows::Win32::System::Com::{COINIT, COINIT_MULTITHREADED, CoInitializeEx, CoUninitialize};
use windows::Win32::UI::WindowsAndMessaging::{
    GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN,
};
use windows::core::HSTRING;

use crate::window_guard;

static NEXT_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct OwnedScreenDc {
    hwnd: Option<HWND>,
    hdc: HDC,
}

impl Drop for OwnedScreenDc {
    fn drop(&mut self) {
        if !self.hdc.is_invalid() {
            // SAFETY: `self.hdc` was acquired via `GetDC` and is released once.
            unsafe {
                let _ = ReleaseDC(self.hwnd, self.hdc);
            }
        }
    }
}

struct OwnedMemDc(HDC);

impl Drop for OwnedMemDc {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` was created via `CreateCompatibleDC` and is deleted once.
            unsafe {
                let _ = DeleteDC(self.0);
            }
        }
    }
}

struct OwnedBitmap(HGDIOBJ);

impl Drop for OwnedBitmap {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` was returned by `CreateDIBSection` and is not selected on drop.
            unsafe {
                let _ = DeleteObject(self.0);
            }
        }
    }
}

struct SelectedObject {
    hdc: HDC,
    prev: HGDIOBJ,
}

impl Drop for SelectedObject {
    fn drop(&mut self) {
        if !self.hdc.is_invalid() && !self.prev.is_invalid() {
            // SAFETY: Restores prior GDI object so `OwnedBitmap` can be deleted cleanly.
            unsafe {
                let _ = SelectObject(self.hdc, self.prev);
            }
        }
    }
}

pub struct CapturedBgra {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u8>,
}

enum MtaCommand {
    EncodePng {
        width: u32,
        height: u32,
        pixels: Vec<u8>,
        reply: Sender<DriverResult<Vec<u8>>>,
    },
    AvailableLanguages {
        reply: Sender<DriverResult<Vec<String>>>,
    },
    RecognizeBgra {
        width: u32,
        height: u32,
        pixels: Vec<u8>,
        lang: Option<String>,
        reply: Sender<DriverResult<CaptureWindowOcrResult>>,
    },
    Shutdown,
}

struct ComGuard {
    should_uninit: bool,
}

impl ComGuard {
    fn init(coinit: COINIT, worker_name: &str) -> Self {
        // SAFETY: Initializing COM once on this worker thread; paired with `CoUninitialize` on Drop.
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
            // all COM handles inside the thread scope drop before `ComGuard`.
            unsafe { CoUninitialize() };
        }
    }
}

/// Unified Windows GDI/WinRT Screen Capture and Local WinRT OCR backend running WinRT work
/// cleanly on a dedicated COM MTA thread (`bv-capture-ocr-mta`).
pub struct WindowsScreenAndOcrBackend {
    cmd_tx: Sender<MtaCommand>,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl WindowsScreenAndOcrBackend {
    pub fn start() -> DriverResult<Self> {
        let (cmd_tx, cmd_rx) = bounded::<MtaCommand>(16);

        let handle = thread::Builder::new()
            .name("bv-capture-ocr-mta".to_owned())
            .spawn(move || {
                let _com_guard = ComGuard::init(COINIT_MULTITHREADED, "bv-capture-ocr-mta");

                while let Ok(cmd) = cmd_rx.recv() {
                    match cmd {
                        MtaCommand::EncodePng {
                            width,
                            height,
                            pixels,
                            reply,
                        } => {
                            let res = encode_bgra_to_png_in_mta(width, height, &pixels)
                                .or_else(|_| encode_bgra_to_stored_png(width, height, &pixels));
                            let _ = reply.send(res);
                        }
                        MtaCommand::AvailableLanguages { reply } => {
                            let _ = reply.send(Ok(list_ocr_languages_in_mta()));
                        }
                        MtaCommand::RecognizeBgra {
                            width,
                            height,
                            pixels,
                            lang,
                            reply,
                        } => {
                            let _ = reply.send(run_local_ocr_in_mta(
                                width,
                                height,
                                &pixels,
                                lang.as_deref(),
                            ));
                        }
                        MtaCommand::Shutdown => break,
                    }
                }
            })
            .map_err(|err| {
                DriverError::Internal(format!("failed to spawn capture/OCR MTA thread: {err}"))
            })?;

        Ok(Self {
            cmd_tx,
            handle: Mutex::new(Some(handle)),
        })
    }

    pub fn shutdown(&self) {
        let _ = self.cmd_tx.send(MtaCommand::Shutdown);
        if let Ok(mut guard) = self.handle.lock()
            && let Some(handle) = guard.take()
        {
            let _ = handle.join();
        }
    }

    fn encode_png(&self, width: u32, height: u32, pixels: Vec<u8>) -> DriverResult<Vec<u8>> {
        let (reply_tx, reply_rx) = bounded(1);
        self.cmd_tx
            .send(MtaCommand::EncodePng {
                width,
                height,
                pixels,
                reply: reply_tx,
            })
            .map_err(|_| DriverError::CaptureFailed("capture worker unavailable".to_owned()))?;
        reply_rx
            .recv()
            .map_err(|_| DriverError::CaptureFailed("capture worker dropped reply".to_owned()))?
    }

    fn recognize_bgra(
        &self,
        width: u32,
        height: u32,
        pixels: Vec<u8>,
        lang: Option<String>,
    ) -> DriverResult<CaptureWindowOcrResult> {
        let (reply_tx, reply_rx) = bounded(1);
        self.cmd_tx
            .send(MtaCommand::RecognizeBgra {
                width,
                height,
                pixels,
                lang,
                reply: reply_tx,
            })
            .map_err(|_| DriverError::OcrUnavailable("OCR worker unavailable".to_owned()))?;
        reply_rx
            .recv()
            .map_err(|_| DriverError::OcrUnavailable("OCR worker dropped reply".to_owned()))?
    }
}

impl Drop for WindowsScreenAndOcrBackend {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl ScreenCaptureBackend for WindowsScreenAndOcrBackend {
    fn capture_window_png_tmp(
        &self,
        params: CaptureWindowPngTmpParams,
    ) -> DriverResult<CaptureWindowPngTmpResult> {
        let res = self.capture_screen(ScreenCaptureParams {
            hwnd: Some(params.hwnd),
            expected_pid: Some(params.expected_pid),
            region: None,
            crop: params.crop,
            output: ScreenCaptureOutput::TempFile,
            tmp_dir: params.tmp_dir,
            max_bytes: Some(usize::try_from(MAX_TMP_CAPTURE_BYTES).unwrap_or(usize::MAX)),
        })?;

        let path = res.path.ok_or_else(|| {
            DriverError::CaptureFailed("temp file capture produced no path".to_owned())
        })?;
        Ok(CaptureWindowPngTmpResult {
            path,
            sha256: res.sha256,
            width: res.width,
            height: res.height,
            size_bytes: res.size_bytes,
        })
    }

    fn capture_screen(&self, params: ScreenCaptureParams) -> DriverResult<ScreenCaptureResult> {
        let cap_cap = match params.output {
            ScreenCaptureOutput::InlineBase64 => params
                .max_bytes
                .unwrap_or(MAX_INLINE_CAPTURE_BYTES)
                .min(MAX_INLINE_CAPTURE_BYTES),
            ScreenCaptureOutput::TempFile => {
                let max_tmp = usize::try_from(MAX_TMP_CAPTURE_BYTES).unwrap_or(usize::MAX);
                params.max_bytes.unwrap_or(max_tmp).min(max_tmp)
            }
        };

        let captured = capture_target_bgra(
            params.hwnd.as_deref(),
            params.expected_pid,
            params.region,
            params.crop,
        )?;
        let width = captured.width;
        let height = captured.height;
        let png = self.encode_png(width, height, captured.pixels)?;

        if png.len() > cap_cap {
            return Err(DriverError::CaptureFailed(format!(
                "encoded PNG ({} bytes) exceeds cap of {cap_cap} bytes",
                png.len()
            )));
        }

        let sha256 = sha256_hex(&png);
        let size_bytes = u64::try_from(png.len()).unwrap_or(u64::MAX);

        match params.output {
            ScreenCaptureOutput::InlineBase64 => Ok(ScreenCaptureResult {
                width,
                height,
                format: "png".to_owned(),
                size_bytes,
                sha256,
                png_base64: Some(base64_encode(&png)),
                path: None,
            }),
            ScreenCaptureOutput::TempFile => {
                let tmp_dir = resolve_private_tmp_dir(params.tmp_dir.as_deref())?;
                let file_path = write_private_png(&tmp_dir, &png)?;
                Ok(ScreenCaptureResult {
                    width,
                    height,
                    format: "png".to_owned(),
                    size_bytes,
                    sha256,
                    png_base64: None,
                    path: Some(file_path.to_string_lossy().into_owned()),
                })
            }
        }
    }
}

impl OcrBackend for WindowsScreenAndOcrBackend {
    fn available_languages(&self) -> DriverResult<Vec<String>> {
        let (reply_tx, reply_rx) = bounded(1);
        self.cmd_tx
            .send(MtaCommand::AvailableLanguages { reply: reply_tx })
            .map_err(|_| DriverError::OcrUnavailable("OCR worker unavailable".to_owned()))?;
        reply_rx.recv().unwrap_or_else(|_| Ok(Vec::new()))
    }

    fn capture_window_ocr(
        &self,
        params: CaptureWindowOcrParams,
    ) -> DriverResult<CaptureWindowOcrResult> {
        self.screen_ocr(ScreenOcrParams {
            hwnd: Some(params.hwnd),
            expected_pid: Some(params.expected_pid),
            region: None,
            crop: params.crop,
            lang: params.lang,
        })
    }

    fn screen_ocr(&self, params: ScreenOcrParams) -> DriverResult<CaptureWindowOcrResult> {
        let captured = capture_target_bgra(
            params.hwnd.as_deref(),
            params.expected_pid,
            params.region,
            params.crop,
        )?;
        self.recognize_bgra(
            captured.width,
            captured.height,
            captured.pixels,
            params.lang,
        )
    }
}

fn capture_target_bgra(
    hwnd_raw: Option<&str>,
    expected_pid: Option<u32>,
    region: Option<[i32; 4]>,
    crop: Option<[i32; 4]>,
) -> DriverResult<CapturedBgra> {
    if let Some(hwnd_str) = hwnd_raw {
        let pid = expected_pid.ok_or_else(|| {
            DriverError::InvalidParams(
                "expected_pid is required when capturing a window".to_owned(),
            )
        })?;
        let hwnd = window_guard::parse_hwnd(hwnd_str)?;
        let verified = window_guard::verify_window(hwnd, pid)?;
        if verified.is_minimized {
            return Err(DriverError::CaptureFailed(format!(
                "window {} is minimized and cannot be captured",
                verified.meta.hwnd
            )));
        }

        let bounds = &verified.window_rect;
        if bounds.width <= 0 || bounds.height <= 0 {
            return Err(DriverError::WindowStale(format!(
                "window {} has empty bounds",
                verified.meta.hwnd
            )));
        }
        let full_w = clamp_dimension(bounds.width)?;
        let full_h = clamp_dimension(bounds.height)?;
        let full = capture_hwnd_dib(verified.hwnd(), bounds, full_w, full_h)?;
        // TOCTOU re-check after GDI capture so a window close/pid swap cannot slip in.
        let _ = window_guard::verify_window(hwnd, pid)?;

        if let Some(c) = crop {
            crop_bgra(full, c)
        } else {
            Ok(full)
        }
    } else {
        let target_region = if let Some([x, y, w, h]) = region.or(crop) {
            WindowBounds {
                x,
                y,
                width: w,
                height: h,
            }
        } else {
            // SAFETY: Querying virtual desktop coordinates via Win32 `GetSystemMetrics`.
            unsafe {
                WindowBounds {
                    x: GetSystemMetrics(SM_XVIRTUALSCREEN),
                    y: GetSystemMetrics(SM_YVIRTUALSCREEN),
                    width: GetSystemMetrics(SM_CXVIRTUALSCREEN),
                    height: GetSystemMetrics(SM_CYVIRTUALSCREEN),
                }
            }
        };

        let width = clamp_dimension(target_region.width)?;
        let height = clamp_dimension(target_region.height)?;
        window_guard::ensure_region_safe(&target_region)?;
        let bgra = capture_screen_region_dib(target_region.x, target_region.y, width, height)?;
        window_guard::ensure_region_safe(&target_region)?;
        Ok(bgra)
    }
}

fn clamp_dimension(val: i32) -> DriverResult<u32> {
    if val <= 0 {
        return Err(DriverError::InvalidParams(format!(
            "capture dimension must be positive, got {val}"
        )));
    }
    let u = u32::try_from(val).unwrap_or(u32::MAX);
    if u > MAX_CAPTURE_DIMENSION {
        return Err(DriverError::InvalidParams(format!(
            "capture dimension {u} exceeds maximum of {MAX_CAPTURE_DIMENSION} px"
        )));
    }
    Ok(u)
}

fn capture_hwnd_dib(
    hwnd: HWND,
    window_rect: &WindowBounds,
    width: u32,
    height: u32,
) -> DriverResult<CapturedBgra> {
    // SAFETY: `GetDC(None)` acquires screen reference DC; closed unconditionally on `OwnedScreenDc::drop`.
    let screen_dc_raw = unsafe { GetDC(None) };
    if screen_dc_raw.is_invalid() {
        return Err(DriverError::CaptureFailed("GetDC(NULL) failed".to_owned()));
    }
    let screen_dc = OwnedScreenDc {
        hwnd: None,
        hdc: screen_dc_raw,
    };

    // SAFETY: Creating memory DC compatible with screen DC; deleted on drop.
    let mem_dc_raw = unsafe { CreateCompatibleDC(Some(screen_dc.hdc)) };
    if mem_dc_raw.is_invalid() {
        return Err(DriverError::CaptureFailed(
            "CreateCompatibleDC failed".to_owned(),
        ));
    }
    let mem_dc = OwnedMemDc(mem_dc_raw);

    let (bitmap, bits_ptr, byte_len) = create_top_down_dib(screen_dc.hdc, width, height)?;
    // SAFETY: Selecting `bitmap.0` into `mem_dc.0`; restored on `SelectedObject::drop` before `OwnedBitmap::drop`.
    let prev = unsafe { SelectObject(mem_dc.0, bitmap.0) };
    if prev.is_invalid() {
        return Err(DriverError::CaptureFailed("SelectObject failed".to_owned()));
    }
    let _selected = SelectedObject {
        hdc: mem_dc.0,
        prev,
    };

    // Prefer `PrintWindow(..., PW_RENDERFULLCONTENT)` so occluded non-minimized windows still render.
    // SAFETY: `mem_dc.0` holds a `width x height` 32bpp DIB; `PrintWindow` renders synchronously.
    let printed = unsafe { PrintWindow(hwnd, mem_dc.0, PW_RENDERFULLCONTENT_FLAG) }.as_bool();
    if !printed {
        // `GetDC(Some(hwnd))` + `BitBlt` can capture composited pixels from overlapping windows;
        // fail closed if any blacklisted, elevated, or locked window intersects `window_rect`.
        window_guard::ensure_region_safe(window_rect)?;
        // SAFETY: Fall back to `GetDC(Some(hwnd))` + `BitBlt` for windows that reject `PrintWindow`.
        let win_dc_raw = unsafe { GetDC(Some(hwnd)) };
        if win_dc_raw.is_invalid() {
            return Err(DriverError::CaptureFailed(
                "PrintWindow and GetDC(hwnd) both failed".to_owned(),
            ));
        }
        let win_dc = OwnedScreenDc {
            hwnd: Some(hwnd),
            hdc: win_dc_raw,
        };
        let w = i32::try_from(width).unwrap_or(i32::MAX);
        let h = i32::try_from(height).unwrap_or(i32::MAX);
        // SAFETY: Copies `width x height` pixels from `win_dc.hdc` into `mem_dc.0`.
        unsafe { BitBlt(mem_dc.0, 0, 0, w, h, Some(win_dc.hdc), 0, 0, SRCCOPY) }
            .map_err(|err| DriverError::CaptureFailed(format!("BitBlt fallback failed: {err}")))?;
    }

    // Force opaque alpha=255 where GDI left alpha bytes zeroed on non-layered windows.
    // SAFETY: `bits_ptr` points to GDI-allocated `byte_len` bytes alive until `bitmap` drops after copy.
    let mut pixels = unsafe { std::slice::from_raw_parts(bits_ptr, byte_len) }.to_vec();
    for px in pixels.as_chunks_mut::<4>().0 {
        if px[3] == 0 {
            px[3] = 255;
        }
    }

    Ok(CapturedBgra {
        width,
        height,
        pixels,
    })
}

fn capture_screen_region_dib(
    x: i32,
    y: i32,
    width: u32,
    height: u32,
) -> DriverResult<CapturedBgra> {
    // SAFETY: `GetDC(None)` acquires virtual desktop DC; released on drop.
    let screen_dc_raw = unsafe { GetDC(None) };
    if screen_dc_raw.is_invalid() {
        return Err(DriverError::CaptureFailed("GetDC(NULL) failed".to_owned()));
    }
    let screen_dc = OwnedScreenDc {
        hwnd: None,
        hdc: screen_dc_raw,
    };

    // SAFETY: Creating memory DC compatible with screen DC.
    let mem_dc_raw = unsafe { CreateCompatibleDC(Some(screen_dc.hdc)) };
    if mem_dc_raw.is_invalid() {
        return Err(DriverError::CaptureFailed(
            "CreateCompatibleDC failed".to_owned(),
        ));
    }
    let mem_dc = OwnedMemDc(mem_dc_raw);

    let (bitmap, bits_ptr, byte_len) = create_top_down_dib(screen_dc.hdc, width, height)?;
    // SAFETY: Restores prior selection on drop before `OwnedBitmap::drop`.
    let prev = unsafe { SelectObject(mem_dc.0, bitmap.0) };
    if prev.is_invalid() {
        return Err(DriverError::CaptureFailed("SelectObject failed".to_owned()));
    }
    let _selected = SelectedObject {
        hdc: mem_dc.0,
        prev,
    };

    let w = i32::try_from(width).unwrap_or(i32::MAX);
    let h = i32::try_from(height).unwrap_or(i32::MAX);
    // SAFETY: Copies screen rectangle `(x, y, w, h)` into our sized DIBSection.
    unsafe { BitBlt(mem_dc.0, 0, 0, w, h, Some(screen_dc.hdc), x, y, SRCCOPY) }
        .map_err(|err| DriverError::CaptureFailed(format!("screen BitBlt failed: {err}")))?;

    // SAFETY: `bits_ptr` points to GDI-allocated `byte_len` bytes alive for `bitmap`'s lifetime.
    let mut pixels = unsafe { std::slice::from_raw_parts(bits_ptr, byte_len) }.to_vec();
    for px in pixels.as_chunks_mut::<4>().0 {
        px[3] = 255;
    }

    Ok(CapturedBgra {
        width,
        height,
        pixels,
    })
}

fn create_top_down_dib(
    hdc: HDC,
    width: u32,
    height: u32,
) -> DriverResult<(OwnedBitmap, *const u8, usize)> {
    let w = i32::try_from(width)
        .map_err(|_| DriverError::InvalidParams("width overflow".to_owned()))?;
    let h = i32::try_from(height)
        .map_err(|_| DriverError::InvalidParams("height overflow".to_owned()))?;
    let bi_size = u32::try_from(std::mem::size_of::<BITMAPINFOHEADER>()).unwrap_or(40);
    let bmi = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: bi_size,
            biWidth: w,
            biHeight: -h, // top-down DIB
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            biSizeImage: 0,
            biXPelsPerMeter: 0,
            biYPelsPerMeter: 0,
            biClrUsed: 0,
            biClrImportant: 0,
        },
        bmiColors: [Default::default(); 1],
    };

    let mut bits_raw: *mut c_void = std::ptr::null_mut();
    // SAFETY: Creates a 32bpp top-down DIB section; handle returned is owned by `OwnedBitmap`.
    let hbmp = unsafe {
        CreateDIBSection(
            Some(hdc),
            &raw const bmi,
            DIB_RGB_COLORS,
            &raw mut bits_raw,
            None,
            0,
        )
    }
    .map_err(|err| DriverError::CaptureFailed(format!("CreateDIBSection failed: {err}")))?;

    if hbmp.is_invalid() || bits_raw.is_null() {
        return Err(DriverError::CaptureFailed(
            "CreateDIBSection returned null buffer".to_owned(),
        ));
    }

    let byte_len = (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| DriverError::CaptureFailed("capture buffer size overflow".to_owned()))?;

    Ok((
        OwnedBitmap(HGDIOBJ(hbmp.0)),
        bits_raw.cast::<u8>(),
        byte_len,
    ))
}

/// Crops a top-down BGRA image safely to `[x, y, w, h]`.
pub fn crop_bgra(src: CapturedBgra, crop: [i32; 4]) -> DriverResult<CapturedBgra> {
    let [cx, cy, cw, ch] = crop;
    if cx < 0 || cy < 0 || cw <= 0 || ch <= 0 {
        return Err(DriverError::InvalidParams(format!(
            "invalid crop rect {crop:?}"
        )));
    }
    let ux = u32::try_from(cx).unwrap_or(u32::MAX);
    let uy = u32::try_from(cy).unwrap_or(u32::MAX);
    let uw = u32::try_from(cw).unwrap_or(u32::MAX);
    let uh = u32::try_from(ch).unwrap_or(u32::MAX);
    if ux.saturating_add(uw) > src.width || uy.saturating_add(uh) > src.height {
        return Err(DriverError::InvalidParams(format!(
            "crop rect {crop:?} exceeds captured {}x{} bounds",
            src.width, src.height
        )));
    }
    let _ = clamp_dimension(cw)?;
    let _ = clamp_dimension(ch)?;

    let src_stride = (src.width as usize) * 4;
    let dst_stride = (uw as usize) * 4;
    let mut out = vec![0u8; dst_stride * (uh as usize)];
    for row in 0..(uh as usize) {
        let src_start = ((uy as usize) + row) * src_stride + (ux as usize) * 4;
        let dst_start = row * dst_stride;
        out[dst_start..dst_start + dst_stride]
            .copy_from_slice(&src.pixels[src_start..src_start + dst_stride]);
    }
    Ok(CapturedBgra {
        width: uw,
        height: uh,
        pixels: out,
    })
}

fn build_software_bitmap(width: u32, height: u32, bgra: &[u8]) -> DriverResult<SoftwareBitmap> {
    let writer = DataWriter::new()
        .map_err(|err| DriverError::Internal(format!("DataWriter::new failed: {err}")))?;
    writer
        .WriteBytes(bgra)
        .map_err(|err| DriverError::Internal(format!("DataWriter::WriteBytes failed: {err}")))?;
    let buffer = writer
        .DetachBuffer()
        .map_err(|err| DriverError::Internal(format!("DataWriter::DetachBuffer failed: {err}")))?;
    let w = i32::try_from(width)
        .map_err(|_| DriverError::InvalidParams("width overflow".to_owned()))?;
    let h = i32::try_from(height)
        .map_err(|_| DriverError::InvalidParams("height overflow".to_owned()))?;
    SoftwareBitmap::CreateCopyWithAlphaFromBuffer(
        &buffer,
        BitmapPixelFormat::Bgra8,
        w,
        h,
        BitmapAlphaMode::Premultiplied,
    )
    .map_err(|err| DriverError::CaptureFailed(format!("SoftwareBitmap failed: {err}")))
}

fn encode_bgra_to_png_in_mta(width: u32, height: u32, bgra: &[u8]) -> DriverResult<Vec<u8>> {
    let bitmap = build_software_bitmap(width, height, bgra)?;
    let stream = InMemoryRandomAccessStream::new().map_err(|err| {
        DriverError::CaptureFailed(format!("InMemoryRandomAccessStream failed: {err}"))
    })?;
    let encoder_id = BitmapEncoder::PngEncoderId()
        .map_err(|err| DriverError::CaptureFailed(format!("PngEncoderId failed: {err}")))?;
    let encoder = BitmapEncoder::CreateAsync(encoder_id, &stream)
        .map_err(|err| {
            DriverError::CaptureFailed(format!("BitmapEncoder::CreateAsync failed: {err}"))
        })?
        .join()
        .map_err(|err| DriverError::CaptureFailed(format!("BitmapEncoder join failed: {err}")))?;

    encoder
        .SetSoftwareBitmap(&bitmap)
        .map_err(|err| DriverError::CaptureFailed(format!("SetSoftwareBitmap failed: {err}")))?;
    encoder
        .FlushAsync()
        .map_err(|err| DriverError::CaptureFailed(format!("FlushAsync failed: {err}")))?
        .join()
        .map_err(|err| DriverError::CaptureFailed(format!("FlushAsync join failed: {err}")))?;

    let size_u64 = stream
        .Size()
        .map_err(|err| DriverError::CaptureFailed(format!("stream Size failed: {err}")))?;
    let size = u32::try_from(size_u64)
        .map_err(|_| DriverError::CaptureFailed("PNG stream size overflow".to_owned()))?;
    let input = stream
        .GetInputStreamAt(0)
        .map_err(|err| DriverError::CaptureFailed(format!("GetInputStreamAt failed: {err}")))?;
    let reader = DataReader::CreateDataReader(&input)
        .map_err(|err| DriverError::CaptureFailed(format!("CreateDataReader failed: {err}")))?;
    let loaded = reader
        .LoadAsync(size)
        .map_err(|err| DriverError::CaptureFailed(format!("DataReader::LoadAsync failed: {err}")))?
        .join()
        .map_err(|err| {
            DriverError::CaptureFailed(format!("DataReader::LoadAsync join failed: {err}"))
        })?;
    let mut out = vec![0u8; loaded as usize];
    reader
        .ReadBytes(&mut out)
        .map_err(|err| DriverError::CaptureFailed(format!("ReadBytes failed: {err}")))?;
    Ok(out)
}

fn list_ocr_languages_in_mta() -> Vec<String> {
    let Ok(langs) = OcrEngine::AvailableRecognizerLanguages() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for lang in langs {
        if let Ok(tag) = lang.LanguageTag() {
            out.push(tag.to_string());
        }
    }
    out
}

fn run_local_ocr_in_mta(
    width: u32,
    height: u32,
    bgra: &[u8],
    lang_tag: Option<&str>,
) -> DriverResult<CaptureWindowOcrResult> {
    let engine = if let Some(tag) = lang_tag {
        let lang = Language::CreateLanguage(&HSTRING::from(tag)).map_err(|err| {
            DriverError::InvalidParams(format!("invalid OCR language tag '{tag}': {err}"))
        })?;
        OcrEngine::TryCreateFromLanguage(&lang).map_err(|err| {
            DriverError::OcrUnavailable(format!("OCR language '{tag}' unavailable: {err}"))
        })?
    } else {
        OcrEngine::TryCreateFromUserProfileLanguages().map_err(|err| {
            DriverError::OcrUnavailable(format!(
                "local Windows.Media.Ocr engine unavailable: {err}"
            ))
        })?
    };

    let language = engine
        .RecognizerLanguage()
        .and_then(|l| l.LanguageTag())
        .map(|s| s.to_string())
        .unwrap_or_default();

    let bitmap = build_software_bitmap(width, height, bgra)
        .map_err(|err| DriverError::OcrUnavailable(err.to_string()))?;
    let ocr_res = engine
        .RecognizeAsync(&bitmap)
        .map_err(|err| DriverError::OcrUnavailable(format!("RecognizeAsync failed: {err}")))?
        .join()
        .map_err(|err| DriverError::OcrUnavailable(format!("RecognizeAsync join failed: {err}")))?;

    let full_text = ocr_res.Text().map(|s| s.to_string()).unwrap_or_default();
    let mut lines = Vec::new();
    if let Ok(ocr_lines) = ocr_res.Lines() {
        for line in ocr_lines {
            let text = line.Text().map(|s| s.to_string()).unwrap_or_default();
            let mut min_x = i32::MAX;
            let mut min_y = i32::MAX;
            let mut max_x = i32::MIN;
            let mut max_y = i32::MIN;
            if let Ok(words) = line.Words() {
                for word in words {
                    if let Ok(rect) = word.BoundingRect() {
                        let wx = rect.X.round() as i32;
                        let wy = rect.Y.round() as i32;
                        let ww = rect.Width.round() as i32;
                        let wh = rect.Height.round() as i32;
                        min_x = min_x.min(wx);
                        min_y = min_y.min(wy);
                        max_x = max_x.max(wx.saturating_add(ww));
                        max_y = max_y.max(wy.saturating_add(wh));
                    }
                }
            }
            let bbox = if min_x <= max_x && min_y <= max_y {
                [
                    min_x,
                    min_y,
                    max_x.saturating_sub(min_x),
                    max_y.saturating_sub(min_y),
                ]
            } else {
                [0, 0, 0, 0]
            };
            lines.push(OcrLine { text, bbox });
        }
    }

    Ok(CaptureWindowOcrResult {
        width,
        height,
        language,
        text: full_text,
        lines,
    })
}

fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

fn validate_raw_tmp_path_syntax(raw: &str) -> DriverResult<()> {
    if raw.contains('\0') {
        return Err(DriverError::BlacklistDenied(
            "tmp_dir must not contain null bytes".to_owned(),
        ));
    }
    if raw.starts_with(r"\\")
        || raw.starts_with("//")
        || raw.starts_with(r"\/")
        || raw.starts_with(r"/\")
    {
        return Err(DriverError::BlacklistDenied(format!(
            "UNC and Win32 device/extended paths are forbidden for tmp_dir: '{raw}'"
        )));
    }
    for comp in Path::new(raw).components() {
        match comp {
            Component::Prefix(prefix) => match prefix.kind() {
                Prefix::Disk(_) => {}
                Prefix::UNC(_, _)
                | Prefix::VerbatimUNC(_, _)
                | Prefix::DeviceNS(_)
                | Prefix::Verbatim(_)
                | Prefix::VerbatimDisk(_) => {
                    return Err(DriverError::BlacklistDenied(format!(
                        "UNC and Win32 device/extended path prefixes are forbidden for tmp_dir: '{raw}'"
                    )));
                }
            },
            Component::ParentDir => {
                return Err(DriverError::BlacklistDenied(format!(
                    "parent directory traversal ('..') is forbidden for tmp_dir: '{raw}'"
                )));
            }
            _ => {}
        }
    }
    Ok(())
}

fn ensure_dir_chain_no_symlinks(path: &Path) -> DriverResult<()> {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => {
                cur.push(comp.as_os_str());
                let meta = fs::symlink_metadata(&cur).map_err(|err| {
                    DriverError::CaptureFailed(format!(
                        "tmp_dir root '{}' is inaccessible: {err}",
                        cur.display()
                    ))
                })?;
                if is_reparse_or_symlink(&meta) || !meta.is_dir() {
                    return Err(DriverError::BlacklistDenied(format!(
                        "tmp_dir root '{}' must be a real non-symlink directory",
                        cur.display()
                    )));
                }
            }
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(DriverError::BlacklistDenied(format!(
                    "parent directory traversal is forbidden in '{}'",
                    path.display()
                )));
            }
            Component::Normal(seg) => {
                cur.push(seg);
                let meta = fs::symlink_metadata(&cur).map_err(|err| {
                    DriverError::CaptureFailed(format!(
                        "tmp_dir segment '{}' does not exist: {err}",
                        cur.display()
                    ))
                })?;
                if is_reparse_or_symlink(&meta) || !meta.is_dir() {
                    return Err(DriverError::BlacklistDenied(format!(
                        "tmp_dir segment '{}' must be a real non-symlink/non-junction directory",
                        cur.display()
                    )));
                }
            }
        }
    }
    Ok(())
}

fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

fn resolve_private_tmp_dir(explicit: Option<&str>) -> DriverResult<PathBuf> {
    let env_root = std::env::var("BLACKVEIL_TMP_DIR").ok();
    resolve_private_tmp_dir_with_root(explicit, env_root.as_deref())
}

fn resolve_private_tmp_dir_with_root(
    explicit: Option<&str>,
    env_root: Option<&str>,
) -> DriverResult<PathBuf> {
    let root_raw = env_root
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            DriverError::CaptureFailed(
                "temp_file capture requires BLACKVEIL_TMP_DIR as trusted containment root (refusing world-readable system temp)"
                    .to_owned(),
            )
        })?;

    validate_raw_tmp_path_syntax(root_raw)?;
    let root_path = Path::new(root_raw);
    if !root_path.is_absolute() {
        return Err(DriverError::BlacklistDenied(format!(
            "BLACKVEIL_TMP_DIR '{root_raw}' must be an absolute path"
        )));
    }
    ensure_dir_chain_no_symlinks(root_path)?;
    let canon_root = fs::canonicalize(root_path).map_err(|err| {
        DriverError::CaptureFailed(format!(
            "failed to canonicalize BLACKVEIL_TMP_DIR '{root_raw}': {err}"
        ))
    })?;
    let clean_root = strip_verbatim_prefix(&canon_root);
    ensure_dir_chain_no_symlinks(&clean_root)?;

    let Some(exp_raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(clean_root);
    };

    validate_raw_tmp_path_syntax(exp_raw)?;
    let exp_path = Path::new(exp_raw);
    let candidate = if exp_path.is_relative() {
        clean_root.join(exp_path)
    } else {
        exp_path.to_path_buf()
    };

    ensure_dir_chain_no_symlinks(&candidate)?;
    let canon_target = fs::canonicalize(&candidate).map_err(|err| {
        DriverError::CaptureFailed(format!("failed to canonicalize tmp_dir '{exp_raw}': {err}"))
    })?;
    if !canon_target.starts_with(&canon_root) {
        return Err(DriverError::BlacklistDenied(format!(
            "tmp_dir '{exp_raw}' escapes trusted BLACKVEIL_TMP_DIR root"
        )));
    }

    let clean_target = strip_verbatim_prefix(&canon_target);
    ensure_dir_chain_no_symlinks(&clean_target)?;
    Ok(clean_target)
}

fn write_private_png(dir: &Path, png: &[u8]) -> DriverResult<PathBuf> {
    let seq = NEXT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = format!("bv_cap_{}_{}.png", std::process::id(), seq);
    let full_path = dir.join(file_name);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&full_path)
        .map_err(|err| DriverError::CaptureFailed(format!("create PNG file failed: {err}")))?;
    file.write_all(png)
        .and_then(|()| file.flush())
        .map_err(|err| DriverError::CaptureFailed(format!("write PNG file failed: {err}")))?;
    Ok(full_path)
}

// ---------------------------------------------------------------------------
// Dependency-free PNG (zlib stored), CRC-32, Adler-32, SHA-256, and Base64
// ---------------------------------------------------------------------------

/// Pure-Rust PNG encoder using RFC 1950/1951 uncompressed deflate blocks (RGBA8).
pub fn encode_bgra_to_stored_png(width: u32, height: u32, bgra: &[u8]) -> DriverResult<Vec<u8>> {
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| DriverError::CaptureFailed("PNG dimensions overflow".to_owned()))?;
    if bgra.len() != expected {
        return Err(DriverError::InvalidParams(format!(
            "BGRA buffer length {} does not match {}x{}x4 ({expected})",
            bgra.len(),
            width,
            height
        )));
    }

    let row_bytes = 1 + (width as usize) * 4;
    let raw_len = row_bytes * (height as usize);
    let mut raw = Vec::with_capacity(raw_len);
    for y in 0..(height as usize) {
        raw.push(0); // filter type 0 (None)
        let row_start = y * (width as usize) * 4;
        for px in bgra[row_start..row_start + (width as usize) * 4]
            .as_chunks::<4>()
            .0
        {
            raw.push(px[2]); // R
            raw.push(px[1]); // G
            raw.push(px[0]); // B
            raw.push(px[3]); // A
        }
    }

    // Wrap `raw` in a valid zlib stream using max 65535-byte stored blocks.
    let mut zlib = Vec::with_capacity(raw.len() + 64);
    zlib.push(0x78);
    zlib.push(0x01);
    let mut offset = 0usize;
    while offset < raw.len() {
        let remaining = raw.len() - offset;
        let chunk_len = remaining.min(u16::MAX as usize);
        let is_last = offset + chunk_len == raw.len();
        zlib.push(u8::from(is_last));
        let len_u16 = u16::try_from(chunk_len).unwrap_or(u16::MAX);
        zlib.extend_from_slice(&len_u16.to_le_bytes());
        zlib.extend_from_slice(&(!len_u16).to_le_bytes());
        zlib.extend_from_slice(&raw[offset..offset + chunk_len]);
        offset += chunk_len;
    }
    if raw.is_empty() {
        zlib.extend_from_slice(&[0x01, 0x00, 0x00, 0xFF, 0xFF]);
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = Vec::with_capacity(zlib.len() + 64);
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // bit depth
    ihdr[9] = 6; // RGBA
    ihdr[10] = 0; // compression method
    ihdr[11] = 0; // filter method
    ihdr[12] = 0; // interlace
    write_png_chunk(&mut png, b"IHDR", &ihdr);
    write_png_chunk(&mut png, b"IDAT", &zlib);
    write_png_chunk(&mut png, b"IEND", &[]);

    Ok(png)
}

fn write_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let mut crc = crc32_update(0xFFFF_FFFF, chunk_type);
    crc = crc32_update(crc, data);
    out.extend_from_slice(&(!crc).to_be_bytes());
}

fn crc32_update(mut crc: u32, bytes: &[u8]) -> u32 {
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    crc
}

fn adler32(bytes: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in bytes {
        a = (a + u32::from(byte)) % MOD_ADLER;
        b = (b + a) % MOD_ADLER;
    }
    (b << 16) | a
}

/// FIPS 180-4 SHA-256 hex digest without external crates.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write;
        let _ = write!(out, "{word:08x}");
    }
    out
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_png_encoder_and_sha256_produce_valid_output() {
        let pixels = vec![
            10, 20, 30, 255, // (0,0)
            40, 50, 60, 255, // (1,0)
            70, 80, 90, 255, // (0,1)
            100, 110, 120, 255, // (1,1)
        ];
        let png = encode_bgra_to_stored_png(2, 2, &pixels).expect("PNG should encode");
        assert_eq!(&png[0..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        assert!(png.windows(4).any(|w| w == b"IHDR"));
        assert!(png.windows(4).any(|w| w == b"IDAT"));
        assert!(png.windows(4).any(|w| w == b"IEND"));
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn private_tmp_dir_refuses_missing_or_empty() {
        assert!(matches!(
            resolve_private_tmp_dir_with_root(None, None),
            Err(DriverError::CaptureFailed(_))
        ));
        assert!(matches!(
            resolve_private_tmp_dir_with_root(Some("   "), None),
            Err(DriverError::CaptureFailed(_))
        ));
        // Even with an explicit dir, missing BLACKVEIL_TMP_DIR must fail closed.
        assert!(matches!(
            resolve_private_tmp_dir_with_root(Some("C:\\Windows\\Temp"), None),
            Err(DriverError::CaptureFailed(_))
        ));
    }

    #[test]
    fn private_tmp_dir_rejects_unc_device_escape_and_junctions() {
        let base = std::env::temp_dir().join(format!(
            "bv_screen_tmp_guard_{}_{}",
            std::process::id(),
            NEXT_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let trusted_root = base.join("trusted_root");
        let nested_ok = trusted_root.join("nested");
        let outside_dir = base.join("outside_dir");
        fs::create_dir_all(&nested_ok).expect("create nested_ok");
        fs::create_dir_all(&outside_dir).expect("create outside_dir");

        let root_str = trusted_root.to_string_lossy().into_owned();

        // Reject UNC & device paths & null byte before any filesystem call.
        for bad in [
            r"\\evil\share\tmp",
            "//evil/share/tmp",
            r"\\?\C:\tmp",
            r"\\.\C:\tmp",
            "nested\0evil",
        ] {
            assert!(
                matches!(
                    resolve_private_tmp_dir_with_root(Some(bad), Some(&root_str)),
                    Err(DriverError::BlacklistDenied(_))
                ),
                "expected BlacklistDenied for {bad:?}"
            );
            assert!(
                matches!(
                    resolve_private_tmp_dir_with_root(None, Some(bad)),
                    Err(DriverError::BlacklistDenied(_))
                ),
                "expected BlacklistDenied when BLACKVEIL_TMP_DIR={bad:?}"
            );
        }

        // Reject paths escaping BLACKVEIL_TMP_DIR.
        let outside_str = outside_dir.to_string_lossy().into_owned();
        assert!(matches!(
            resolve_private_tmp_dir_with_root(Some(&outside_str), Some(&root_str)),
            Err(DriverError::BlacklistDenied(_))
        ));
        let traversal = format!("{root_str}\\..\\outside_dir");
        assert!(matches!(
            resolve_private_tmp_dir_with_root(Some(&traversal), Some(&root_str)),
            Err(DriverError::BlacklistDenied(_))
        ));

        // Accept trusted root itself and real subdirectory inside trusted root.
        assert!(resolve_private_tmp_dir_with_root(None, Some(&root_str)).is_ok());
        assert!(resolve_private_tmp_dir_with_root(Some("nested"), Some(&root_str)).is_ok());
        let nested_str = nested_ok.to_string_lossy().into_owned();
        assert!(resolve_private_tmp_dir_with_root(Some(&nested_str), Some(&root_str)).is_ok());

        // Reject NTFS junction inside trusted root.
        let junction_path = trusted_root.join("junction_link");
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction_path.to_string_lossy(),
                &outside_dir.to_string_lossy(),
            ])
            .status()
            .expect("invoke mklink /J");
        assert!(status.success(), "mklink /J should succeed unprivileged");

        let junction_str = junction_path.to_string_lossy().into_owned();
        assert!(matches!(
            resolve_private_tmp_dir_with_root(Some(&junction_str), Some(&root_str)),
            Err(DriverError::BlacklistDenied(_))
        ));
        assert!(matches!(
            resolve_private_tmp_dir_with_root(Some("junction_link"), Some(&root_str)),
            Err(DriverError::BlacklistDenied(_))
        ));

        // Clean up junction before remove_dir_all.
        let _ = fs::remove_dir(&junction_path);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn crop_bgra_validates_bounds() {
        let src = CapturedBgra {
            width: 4,
            height: 4,
            pixels: vec![0xAA; 4 * 4 * 4],
        };
        assert!(matches!(
            crop_bgra(src, [2, 2, 3, 3]),
            Err(DriverError::InvalidParams(_))
        ));
        let src2 = CapturedBgra {
            width: 4,
            height: 4,
            pixels: vec![0xBB; 4 * 4 * 4],
        };
        let cropped = crop_bgra(src2, [1, 1, 2, 2]).expect("valid crop");
        assert_eq!(cropped.width, 2);
        assert_eq!(cropped.height, 2);
        assert_eq!(cropped.pixels.len(), 16);
    }

    #[test]
    #[ignore = "requires interactive Windows desktop session"]
    fn live_winrt_ocr_available_languages() {
        let backend = WindowsScreenAndOcrBackend::start().expect("capture/OCR backend starts");
        let langs = backend
            .available_languages()
            .expect("available_languages succeeds");
        assert!(!langs.is_empty());
        backend.shutdown();
    }
}
