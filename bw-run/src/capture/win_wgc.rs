use crate::capture::entropy::{analyze_dynamic_image, encode_stripped_webp_1280, FrameAnalysis};

#[derive(Debug, Clone)]
pub struct CroppedCapture {
    pub webp_bytes: Vec<u8>,
    pub analysis: FrameAnalysis,
}

/// Captures strictly the target process's main window client rectangle (`GetClientRect`) — never
/// the full desktop or taskbar — and encodes a metadata-stripped <=1280px WebP.
#[cfg(windows)]
pub fn capture_target_window_client_rect(target_pid: u32) -> Result<CroppedCapture, String> {
    use image::{DynamicImage, RgbaImage};
    use windows::Win32::Foundation::{BOOL, HWND, LPARAM, RECT};
    use windows::Win32::Graphics::Gdi::{
        BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDC,
        GetDIBits, ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS,
        SRCCOPY,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetClientRect, GetWindowThreadProcessId, IsWindowVisible,
    };

    struct FindCtx {
        pid: u32,
        hwnd: Option<HWND>,
    }

    unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let ctx = &mut *(lparam.0 as *mut FindCtx);
        let mut win_pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, Some(&mut win_pid));
        if win_pid == ctx.pid && IsWindowVisible(hwnd).as_bool() {
            let mut rect = RECT::default();
            if GetClientRect(hwnd, &mut rect).is_ok()
                && (rect.right - rect.left) >= 64
                && (rect.bottom - rect.top) >= 64
            {
                ctx.hwnd = Some(hwnd);
                return BOOL(0);
            }
        }
        BOOL(1)
    }

    let mut ctx = FindCtx {
        pid: target_pid,
        hwnd: None,
    };
    unsafe {
        let _ = EnumWindows(Some(enum_proc), LPARAM(&mut ctx as *mut FindCtx as isize));
    }

    let hwnd = ctx
        .hwnd
        .ok_or_else(|| format!("No visible client window found for PID {}", target_pid))?;

    unsafe {
        let mut rect = RECT::default();
        GetClientRect(hwnd, &mut rect)
            .map_err(|e| format!("GetClientRect failed for target HWND: {}", e))?;
        let width = (rect.right - rect.left).max(1) as u32;
        let height = (rect.bottom - rect.top).max(1) as u32;

        let hdc_window = GetDC(hwnd);
        if hdc_window.is_invalid() {
            return Err("GetDC failed for target window".into());
        }
        let hdc_mem = CreateCompatibleDC(hdc_window);
        let hbitmap = CreateCompatibleBitmap(hdc_window, width as i32, height as i32);
        let old_obj = SelectObject(hdc_mem, hbitmap);

        let blit_ok = BitBlt(
            hdc_mem,
            0,
            0,
            width as i32,
            height as i32,
            hdc_window,
            0,
            0,
            SRCCOPY,
        )
        .is_ok();

        let mut bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: width as i32,
                biHeight: -(height as i32), // top-down DIB
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };

        let mut bgra = vec![0u8; (width as usize) * (height as usize) * 4];
        if blit_ok {
            GetDIBits(
                hdc_mem,
                hbitmap,
                0,
                height,
                Some(bgra.as_mut_ptr() as *mut _),
                &mut bmi,
                DIB_RGB_COLORS,
            );
        }

        SelectObject(hdc_mem, old_obj);
        let _ = DeleteObject(hbitmap);
        let _ = DeleteDC(hdc_mem);
        ReleaseDC(hwnd, hdc_window);

        if !blit_ok {
            return Err("Client-rect BitBlt failed".into());
        }

        // Convert BGRA -> RGBA
        for px in bgra.chunks_exact_mut(4) {
            px.swap(0, 2);
            px[3] = 255;
        }
        let rgba = RgbaImage::from_raw(width, height, bgra)
            .ok_or_else(|| "Failed to build RGBA image buffer".to_string())?;
        let dyn_img = DynamicImage::ImageRgba8(rgba);
        let webp_bytes = encode_stripped_webp_1280(&dyn_img)?;
        let mut analysis = analyze_dynamic_image(&dyn_img);
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(&webp_bytes);
        analysis.sha256 = hex::encode(h.finalize());

        Ok(CroppedCapture {
            webp_bytes,
            analysis,
        })
    }
}

#[cfg(not(windows))]
pub fn capture_target_window_client_rect(_target_pid: u32) -> Result<CroppedCapture, String> {
    Err("Window client-rect capture is currently implemented for Windows targets (v0.1).".into())
}
