//! Frame pacing from Windows.Graphics.Capture (WGC), independent of ETW/PresentMon.
//!
//! PresentMon depends on a real-time ETW session: it needs Administrator or "Performance Log Users"
//! rights, and on some machines (several PresentMon-based tools already tracing the same graphics
//! providers, hybrid-GPU laptops) its consumer records zero presents even when elevated. WGC needs
//! neither: DWM hands us a `FrameArrived` event for every new frame the target window actually
//! shows on screen, stamped with `SystemRelativeTime` (QPC, 100 ns units). Intervals between those
//! stamps are the window's displayed frame times (capped at the display refresh rate, and a
//! perfectly static image produces no new frames). No pixels are read or kept here.

use std::sync::{Arc, Mutex};

/// Converts WGC `SystemRelativeTime` stamps (100 ns ticks) into frame intervals in milliseconds.
/// Non-increasing stamps are skipped; gaps over 5 s are dropped (window hidden/minimised/stalled
/// windows are a loading screen, not a 0.2 fps frame).
pub fn intervals_ms_from_ticks(prev_last: Option<i64>, ticks: &[i64]) -> (Vec<f64>, Option<i64>) {
    let mut out = Vec::with_capacity(ticks.len());
    let mut last = prev_last;
    for &t in ticks {
        if let Some(p) = last {
            if t <= p {
                continue;
            }
            let ms = (t - p) as f64 / 10_000.0;
            if ms > 0.0 && ms <= 5_000.0 {
                out.push(ms);
            }
        }
        last = Some(t);
    }
    (out, last)
}

pub struct WgcFrameCounter {
    ticks: Arc<Mutex<Vec<i64>>>,
    last_tick: Option<i64>,
    pub hwnd: isize,
    pub frames: u64,
    #[cfg(windows)]
    inner: win::Session,
}

impl WgcFrameCounter {
    /// Starts counting frames for `hwnd`. Fails cleanly on systems without WGC (pre-1903, Server
    /// Core, sessions without a GPU) so callers can carry on without it.
    #[cfg(windows)]
    pub fn start(hwnd: isize) -> Result<Self, String> {
        let ticks = Arc::new(Mutex::new(Vec::new()));
        let inner = win::Session::start(hwnd, Arc::clone(&ticks))?;
        Ok(Self { ticks, last_tick: None, hwnd, frames: 0, inner })
    }

    #[cfg(not(windows))]
    pub fn start(_hwnd: isize) -> Result<Self, String> {
        Err("Windows.Graphics.Capture is only available on Windows".into())
    }

    /// Frame intervals (ms) observed since the previous call.
    pub fn drain_intervals_ms(&mut self) -> Vec<f64> {
        let ticks: Vec<i64> = self.ticks.lock().map(|mut g| std::mem::take(&mut *g)).unwrap_or_default();
        self.frames += ticks.len() as u64;
        let (out, last) = intervals_ms_from_ticks(self.last_tick, &ticks);
        self.last_tick = last;
        out
    }

    /// True while the capture item is alive (the window still exists).
    pub fn is_alive(&self) -> bool {
        #[cfg(windows)]
        {
            self.inner.is_alive()
        }
        #[cfg(not(windows))]
        {
            false
        }
    }
}

/// Largest visible, non-cloaked top-level window owned by any of `pids` (client area >= 64x64).
#[cfg(windows)]
pub fn find_presenting_window(pids: &[u32]) -> Option<isize> {
    use windows::Win32::Foundation::{BOOL, HWND, LPARAM, RECT};
    use windows::Win32::Graphics::Dwm::{DwmGetWindowAttribute, DWMWA_CLOAKED};
    use windows::Win32::UI::WindowsAndMessaging::{EnumWindows, GetClientRect, GetWindowThreadProcessId, IsIconic, IsWindowVisible};

    struct Ctx<'a> {
        pids: &'a [u32],
        best: Option<HWND>,
        area: i64,
    }
    unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let ctx = &mut *(lparam.0 as *mut Ctx);
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
        if !ctx.pids.contains(&pid) || !IsWindowVisible(hwnd).as_bool() || IsIconic(hwnd).as_bool() {
            return BOOL(1);
        }
        let mut cloaked: u32 = 0;
        let is_cloaked = DwmGetWindowAttribute(hwnd, DWMWA_CLOAKED, &mut cloaked as *mut u32 as *mut _, 4).is_ok() && cloaked != 0;
        if is_cloaked {
            return BOOL(1);
        }
        let mut rect = RECT::default();
        if GetClientRect(hwnd, &mut rect).is_ok() {
            let (w, h) = ((rect.right - rect.left) as i64, (rect.bottom - rect.top) as i64);
            if w >= 64 && h >= 64 && w * h > ctx.area {
                ctx.area = w * h;
                ctx.best = Some(hwnd);
            }
        }
        BOOL(1)
    }
    if pids.is_empty() {
        return None;
    }
    let mut ctx = Ctx { pids, best: None, area: 0 };
    unsafe {
        let _ = EnumWindows(Some(enum_proc), LPARAM(&mut ctx as *mut Ctx as isize));
    }
    ctx.best.map(|h| h.0 as isize)
}

#[cfg(not(windows))]
pub fn find_presenting_window(_pids: &[u32]) -> Option<isize> {
    None
}

/// Owning process of a window handle.
#[cfg(windows)]
pub fn window_pid(hwnd: isize) -> Option<u32> {
    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::WindowsAndMessaging::GetWindowThreadProcessId;
    let mut pid = 0u32;
    unsafe {
        GetWindowThreadProcessId(HWND(hwnd as *mut _), Some(&mut pid));
    }
    (pid != 0).then_some(pid)
}

#[cfg(not(windows))]
pub fn window_pid(_hwnd: isize) -> Option<u32> {
    None
}

#[cfg(windows)]
mod win {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use windows::core::{factory, IInspectable, Interface};
    use windows::Foundation::TypedEventHandler;
    use windows::Graphics::Capture::{Direct3D11CaptureFramePool, GraphicsCaptureItem, GraphicsCaptureSession};
    use windows::Graphics::DirectX::Direct3D11::IDirect3DDevice;
    use windows::Graphics::DirectX::DirectXPixelFormat;
    use windows::Win32::Foundation::{HMODULE, HWND};
    use windows::Win32::Graphics::Direct3D::{D3D_DRIVER_TYPE, D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_WARP};
    use windows::Win32::Graphics::Direct3D11::{D3D11CreateDevice, ID3D11Device, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_SDK_VERSION};
    use windows::Win32::Graphics::Dxgi::IDXGIDevice;
    use windows::Win32::System::WinRT::Direct3D11::CreateDirect3D11DeviceFromDXGIDevice;
    use windows::Win32::System::WinRT::Graphics::Capture::IGraphicsCaptureItemInterop;
    use windows::Win32::System::WinRT::{RoInitialize, RO_INIT_MULTITHREADED};

    pub struct Session {
        session: GraphicsCaptureSession,
        pool: Direct3D11CaptureFramePool,
        alive: Arc<AtomicBool>,
        item: GraphicsCaptureItem,
        closed_token: Option<windows::Foundation::EventRegistrationToken>,
    }

    fn d3d_device() -> Result<IDirect3DDevice, String> {
        let try_type = |driver: D3D_DRIVER_TYPE| -> Option<ID3D11Device> {
            let mut dev: Option<ID3D11Device> = None;
            unsafe {
                D3D11CreateDevice(None, driver, HMODULE::default(), D3D11_CREATE_DEVICE_BGRA_SUPPORT, None, D3D11_SDK_VERSION, Some(&mut dev), None, None).ok()?;
            }
            dev
        };
        let d3d = try_type(D3D_DRIVER_TYPE_HARDWARE)
            .or_else(|| try_type(D3D_DRIVER_TYPE_WARP))
            .ok_or_else(|| "D3D11CreateDevice failed".to_string())?;
        let dxgi: IDXGIDevice = d3d.cast().map_err(|e| format!("IDXGIDevice: {e}"))?;
        let inspectable = unsafe { CreateDirect3D11DeviceFromDXGIDevice(&dxgi) }.map_err(|e| format!("CreateDirect3D11DeviceFromDXGIDevice: {e}"))?;
        inspectable.cast::<IDirect3DDevice>().map_err(|e| format!("IDirect3DDevice: {e}"))
    }

    impl Session {
        pub fn start(hwnd: isize, ticks: Arc<Mutex<Vec<i64>>>) -> Result<Self, String> {
            // Harmless if already initialised (S_FALSE) or initialised differently (RPC_E_CHANGED_MODE).
            unsafe {
                let _ = RoInitialize(RO_INIT_MULTITHREADED);
            }
            if !GraphicsCaptureSession::IsSupported().unwrap_or(false) {
                return Err("Windows.Graphics.Capture is not supported on this system".into());
            }
            let interop = factory::<GraphicsCaptureItem, IGraphicsCaptureItemInterop>().map_err(|e| format!("capture interop: {e}"))?;
            let item: GraphicsCaptureItem = unsafe { interop.CreateForWindow(HWND(hwnd as *mut _)) }.map_err(|e| format!("CreateForWindow: {e}"))?;
            let device = d3d_device()?;
            let size = item.Size().map_err(|e| format!("item size: {e}"))?;
            let pool = Direct3D11CaptureFramePool::CreateFreeThreaded(&device, DirectXPixelFormat::B8G8R8A8UIntNormalized, 2, size)
                .map_err(|e| format!("frame pool: {e}"))?;

            let sink = Arc::clone(&ticks);
            pool.FrameArrived(&TypedEventHandler::<Direct3D11CaptureFramePool, IInspectable>::new(move |sender, _| {
                if let Some(pool) = sender.as_ref() {
                    // Drain every queued frame; each one is a distinct displayed frame.
                    while let Ok(frame) = pool.TryGetNextFrame() {
                        if let Ok(t) = frame.SystemRelativeTime() {
                            if let Ok(mut g) = sink.lock() {
                                g.push(t.Duration);
                            }
                        }
                        let _ = frame.Close();
                    }
                }
                Ok(())
            }))
            .map_err(|e| format!("FrameArrived: {e}"))?;

            let alive = Arc::new(AtomicBool::new(true));
            let alive_flag = Arc::clone(&alive);
            let closed_token = item
                .Closed(&TypedEventHandler::<GraphicsCaptureItem, IInspectable>::new(move |_, _| {
                    alive_flag.store(false, Ordering::SeqCst);
                    Ok(())
                }))
                .ok();

            let session = pool.CreateCaptureSession(&item).map_err(|e| format!("capture session: {e}"))?;
            // Optional on older builds; never fatal.
            let _ = session.SetIsCursorCaptureEnabled(false);
            let _ = session.SetIsBorderRequired(false);
            session.StartCapture().map_err(|e| format!("StartCapture: {e}"))?;
            Ok(Self { session, pool, alive, item, closed_token })
        }

        pub fn is_alive(&self) -> bool {
            self.alive.load(Ordering::SeqCst)
        }
    }

    impl Drop for Session {
        fn drop(&mut self) {
            if let Some(tok) = self.closed_token.take() {
                let _ = self.item.RemoveClosed(tok);
            }
            let _ = self.session.Close();
            let _ = self.pool.Close();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_ticks_to_ms_and_carries_last_stamp() {
        let (a, last) = intervals_ms_from_ticks(None, &[0, 166_667, 333_334]);
        assert_eq!(a.len(), 2);
        assert!((a[0] - 16.6667).abs() < 1e-3);
        let (b, _) = intervals_ms_from_ticks(last, &[500_000]);
        assert_eq!(b.len(), 1);
        assert!((b[0] - 16.6666).abs() < 1e-3);
    }

    #[test]
    fn skips_non_increasing_and_long_gaps() {
        let (a, _) = intervals_ms_from_ticks(Some(100), &[100, 50, 100 + 60_000_000, 100 + 60_166_667]);
        // 100 and 50 skipped (not increasing); 6 s gap dropped; then one 16.7 ms interval.
        assert_eq!(a.len(), 1);
        assert!((a[0] - 16.6667).abs() < 1e-3);
    }
}
