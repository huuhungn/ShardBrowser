//! Small pictures of the running browser windows, for the live view of the Browsers page.
//!
//! Windows draws the picture from the window it already composes, so nothing is asked of the
//! browser or its pages: a launch without a DevTools port works too, and a page cannot notice.
//! A picture shows whatever the profile shows, so it stays in memory: it is never written to
//! disk or a log, and the local API and the MCP server do not offer it.

use serde::Serialize;

/// Size of a picture at most, in pixels: sharp on a tile at 150 % scaling.
const MAX_WIDTH: i32 = 480;
const MAX_HEIGHT: i32 = 300;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "camelCase")]
#[cfg_attr(not(windows), allow(dead_code))]
pub enum LiveView {
    /// `stamp` names this picture: send it back to be told `Same` while nothing changed.
    Picture {
        stamp: String,
        url: String,
    },
    Same,
    Minimized,
    /// Headless, still opening, or not answering.
    NoWindow,
}

/// How a window of `w` x `h` is drawn: the part of the height kept (from the top), then the size
/// of the picture. A window narrower than a picture is not enlarged.
#[cfg_attr(not(windows), allow(dead_code))]
fn layout(w: i32, h: i32) -> (i32, i32, i32) {
    let kept = h.min((w * MAX_HEIGHT / MAX_WIDTH).max(1));
    let out_w = w.min(MAX_WIDTH);
    (kept, out_w, (kept * out_w / w).max(1))
}

/// A picture of BGRX rows, top first: Windows leaves the fourth byte of a pixel undefined.
#[cfg_attr(not(windows), allow(dead_code))]
fn picture(bgrx: &[u8], w: i32, h: i32, seen: Option<&str>) -> anyhow::Result<LiveView> {
    use base64::Engine;
    use std::hash::{DefaultHasher, Hash, Hasher};

    let mut hasher = DefaultHasher::new();
    (w, h, bgrx).hash(&mut hasher);
    let stamp = format!("{:016x}", hasher.finish());
    if seen == Some(stamp.as_str()) {
        return Ok(LiveView::Same);
    }
    let rgb: Vec<u8> = bgrx
        .as_chunks::<4>()
        .0
        .iter()
        .flat_map(|px| [px[2], px[1], px[0]])
        .collect();
    let mut file = Vec::new();
    let mut encoder = png::Encoder::new(&mut file, w as u32, h as u32);
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_depth(png::BitDepth::Eight);
    encoder.set_compression(png::Compression::Fast);
    encoder.write_header()?.write_image_data(&rgb)?;
    let data = base64::engine::general_purpose::STANDARD.encode(file);
    Ok(LiveView::Picture {
        stamp,
        url: format!("data:image/png;base64,{data}"),
    })
}

#[cfg(windows)]
mod win {
    use super::{layout, picture, LiveView};
    use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM, RECT};
    use windows_sys::Win32::Graphics::Gdi::{
        CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GdiFlush, GetDC,
        GetDIBits, ReleaseDC, SelectObject, SetBrushOrgEx, SetStretchBltMode, StretchBlt,
        BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HALFTONE, HBITMAP, HDC, SRCCOPY,
    };
    use windows_sys::Win32::Storage::Xps::{PrintWindow, PW_CLIENTONLY};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, FindWindowExW, GetClassNameW, GetClientRect, GetWindow, GetWindowLongW,
        GetWindowThreadProcessId, IsIconic, IsWindowVisible, SendMessageTimeoutW,
        SetForegroundWindow, ShowWindowAsync, GWL_EXSTYLE, GW_OWNER, HWND_MESSAGE,
        PW_RENDERFULLCONTENT, SMTO_ABORTIFHUNG, SW_RESTORE, WM_NULL, WS_EX_TOPMOST,
    };

    /// The process of the browser that holds `udd`. Chromium names a hidden window after the folder
    /// so a second start can find the first. The process we started is not always the browser:
    /// with administrator rights it starts itself again without them and exits.
    pub fn browser_of(udd: &std::path::Path) -> Option<u32> {
        use std::os::windows::ffi::OsStrExt;
        let class: Vec<u16> = "Chrome_MessageWindow\0".encode_utf16().collect();
        let title: Vec<u16> = udd.as_os_str().encode_wide().chain([0]).collect();
        let mut pid = 0;
        // SAFETY: both strings end in a zero and outlive the call.
        unsafe {
            let hwnd = FindWindowExW(
                HWND_MESSAGE,
                std::ptr::null_mut(),
                class.as_ptr(),
                title.as_ptr(),
            );
            if !hwnd.is_null() {
                GetWindowThreadProcessId(hwnd, &mut pid);
            }
        }
        (pid != 0).then_some(pid)
    }

    /// The browser window of `pid` used last, a minimised one only when there is no other.
    /// Menus, bubbles and popups have an owner. A window that stays on top is a last resort:
    /// picture-in-picture, unless a tool pinned the browser itself.
    fn browser_window(pid: u32) -> Option<HWND> {
        struct Search {
            pid: u32,
            open: HWND,
            minimized: HWND,
            on_top: HWND,
        }
        unsafe extern "system" fn each(hwnd: HWND, search: LPARAM) -> BOOL {
            let search = &mut *(search as *mut Search);
            let mut owner = 0;
            GetWindowThreadProcessId(hwnd, &mut owner);
            if owner != search.pid
                || IsWindowVisible(hwnd) == 0
                || !GetWindow(hwnd, GW_OWNER).is_null()
            {
                return 1;
            }
            let mut class = [0u16; 32];
            let len = GetClassNameW(hwnd, class.as_mut_ptr(), class.len() as i32).max(0) as usize;
            if String::from_utf16_lossy(&class[..len]) != "Chrome_WidgetWin_1" {
                return 1;
            }
            if GetWindowLongW(hwnd, GWL_EXSTYLE) as u32 & WS_EX_TOPMOST != 0 {
                if search.on_top.is_null() {
                    search.on_top = hwnd;
                }
                return 1;
            }
            if IsIconic(hwnd) != 0 {
                if search.minimized.is_null() {
                    search.minimized = hwnd;
                }
                return 1;
            }
            search.open = hwnd;
            0 // Windows lists the top window first.
        }
        let mut search = Search {
            pid,
            open: std::ptr::null_mut(),
            minimized: std::ptr::null_mut(),
            on_top: std::ptr::null_mut(),
        };
        // SAFETY: `search` outlives the call, which runs `each` on this thread only.
        unsafe { EnumWindows(Some(each), &mut search as *mut Search as LPARAM) };
        [search.open, search.minimized, search.on_top]
            .into_iter()
            .find(|hwnd| !hwnd.is_null())
    }

    /// A drawing surface of the size asked for, freed when it drops.
    struct Canvas {
        dc: HDC,
        bitmap: HBITMAP,
        before: *mut core::ffi::c_void,
    }

    impl Canvas {
        fn new(like: HDC, w: i32, h: i32) -> Option<Self> {
            // SAFETY: both handles are checked, and `Drop` frees each exactly once.
            unsafe {
                let dc = CreateCompatibleDC(like);
                if dc.is_null() {
                    return None;
                }
                let bitmap = CreateCompatibleBitmap(like, w, h);
                if bitmap.is_null() {
                    DeleteDC(dc);
                    return None;
                }
                let before = SelectObject(dc, bitmap);
                Some(Self { dc, bitmap, before })
            }
        }
    }

    impl Drop for Canvas {
        fn drop(&mut self) {
            // SAFETY: made together in `new`; the bitmap is deselected before it is deleted.
            unsafe {
                SelectObject(self.dc, self.before);
                DeleteObject(self.bitmap);
                DeleteDC(self.dc);
            }
        }
    }

    /// The window as BGRX rows with the size of the picture, or `None` when Windows would not draw it.
    fn pixels(hwnd: HWND) -> Option<(Vec<u8>, i32, i32)> {
        // SAFETY: plain GDI calls on handles that are checked, sized by the rectangle just read
        // and released by `Canvas` and `ReleaseDC`.
        unsafe {
            let mut area: RECT = std::mem::zeroed();
            if GetClientRect(hwnd, &mut area) == 0 || area.right < 1 || area.bottom < 1 {
                return None;
            }
            let (w, h) = (area.right, area.bottom);
            let (kept, out_w, out_h) = layout(w, h);
            let screen = GetDC(std::ptr::null_mut());
            if screen.is_null() {
                return None;
            }
            let canvases = Canvas::new(screen, w, h).zip(Canvas::new(screen, out_w, out_h));
            let drawn = canvases.and_then(|(full, small)| {
                if PrintWindow(hwnd, full.dc, PW_CLIENTONLY | PW_RENDERFULLCONTENT) == 0 {
                    return None;
                }
                SetStretchBltMode(small.dc, HALFTONE);
                SetBrushOrgEx(small.dc, 0, 0, std::ptr::null_mut());
                if StretchBlt(
                    small.dc, 0, 0, out_w, out_h, full.dc, 0, 0, w, kept, SRCCOPY,
                ) == 0
                {
                    return None;
                }
                GdiFlush();
                // GetDIBits wants a bitmap no surface holds. `Drop` may put it back twice.
                SelectObject(small.dc, small.before);
                let mut info: BITMAPINFO = std::mem::zeroed();
                info.bmiHeader = BITMAPINFOHEADER {
                    biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: out_w,
                    biHeight: -out_h, // Negative: the top row first.
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB,
                    ..std::mem::zeroed()
                };
                let mut rows = vec![0u8; (out_w * out_h * 4) as usize];
                let lines = GetDIBits(
                    small.dc,
                    small.bitmap,
                    0,
                    out_h as u32,
                    rows.as_mut_ptr().cast(),
                    &mut info,
                    DIB_RGB_COLORS,
                );
                (lines == out_h).then_some((rows, out_w, out_h))
            });
            ReleaseDC(std::ptr::null_mut(), screen);
            drawn
        }
    }

    pub fn view(pid: u32, seen: Option<&str>) -> anyhow::Result<LiveView> {
        let Some(hwnd) = browser_window(pid) else {
            return Ok(LiveView::NoWindow);
        };
        // SAFETY: both only read the state of a window, and accept one that is gone.
        if unsafe { IsIconic(hwnd) } != 0 {
            return Ok(LiveView::Minimized);
        }
        // Drawing waits for the browser without a limit, so a stuck one must be found out first.
        // SAFETY: an empty message with no pointers in it.
        let answers = unsafe {
            SendMessageTimeoutW(
                hwnd,
                WM_NULL,
                0,
                0,
                SMTO_ABORTIFHUNG,
                500,
                std::ptr::null_mut(),
            )
        };
        if answers == 0 {
            return Ok(LiveView::NoWindow);
        }
        match pixels(hwnd) {
            Some((rows, w, h)) => picture(&rows, w, h, seen),
            None => Ok(LiveView::NoWindow),
        }
    }

    /// Bring the browser window of `pid` in front of the others. False when it has none.
    pub fn show(pid: u32) -> bool {
        let Some(hwnd) = browser_window(pid) else {
            return false;
        };
        // SAFETY: plain calls on a window handle; a window that is gone makes them fail.
        unsafe {
            if IsIconic(hwnd) != 0 {
                ShowWindowAsync(hwnd, SW_RESTORE);
            }
            SetForegroundWindow(hwnd);
        }
        true
    }
}

/// The browser of a running profile.
#[cfg(windows)]
fn pid_of(profile_id: &str) -> Option<u32> {
    let started = crate::process::Tracker::shared()
        .running()
        .into_iter()
        .find(|p| p.profile_id == profile_id)?
        .pid;
    let udd = crate::profile::user_data_dir(profile_id).ok()?;
    Some(win::browser_of(&udd).unwrap_or(started))
}

/// What the window of a running profile shows now. `seen` is the stamp of the picture the
/// caller already has.
#[tauri::command]
pub async fn profile_live_view(
    profile_id: String,
    seen: Option<String>,
) -> Result<LiveView, String> {
    #[cfg(windows)]
    {
        // One window at a time: a wall of twenty must not take every core at once.
        static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        let _turn = ONE.lock().await;
        tauri::async_runtime::spawn_blocking(move || match pid_of(&profile_id) {
            Some(pid) => win::view(pid, seen.as_deref()),
            None => Ok(LiveView::NoWindow),
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
    }
    #[cfg(not(windows))]
    {
        let _ = (profile_id, seen);
        Ok(LiveView::NoWindow)
    }
}

/// Bring a running profile's window to the front. False when it has no window to show.
#[tauri::command(async)]
pub fn profile_show_window(profile_id: String) -> bool {
    #[cfg(windows)]
    return pid_of(&profile_id).is_some_and(win::show);
    #[cfg(not(windows))]
    {
        let _ = profile_id;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_window_is_cut_to_the_shape_of_a_picture_and_never_enlarged() {
        assert_eq!(layout(1920, 1040), (1040, 480, 260));
        // Taller than the picture: the top of the page is the part that says what it is.
        assert_eq!(layout(960, 1600), (600, 480, 300));
        assert_eq!(layout(300, 100), (100, 300, 100));
        assert_eq!(layout(5000, 1), (1, 480, 1));
    }

    #[test]
    fn a_picture_is_sent_once_until_it_changes() {
        let red = [0, 0, 255, 0].repeat(6);
        let LiveView::Picture { stamp, url } = picture(&red, 3, 2, None).unwrap() else {
            panic!("expected a picture");
        };
        assert_eq!(picture(&red, 3, 2, Some(&stamp)).unwrap(), LiveView::Same);
        // Same bytes, another shape: not the same picture.
        assert_ne!(picture(&red, 2, 3, Some(&stamp)).unwrap(), LiveView::Same);

        use base64::Engine;
        let file = base64::engine::general_purpose::STANDARD
            .decode(url.strip_prefix("data:image/png;base64,").unwrap())
            .unwrap();
        let mut reader = png::Decoder::new(file.as_slice()).read_info().unwrap();
        let mut rgb = vec![0; reader.output_buffer_size()];
        let info = reader.next_frame(&mut rgb).unwrap();
        assert_eq!((info.width, info.height), (3, 2));
        assert_eq!(rgb, [255, 0, 0].repeat(6));
    }

    /// Needs the engine and opens a window, so it only runs when asked for, on a desktop nobody
    /// looks at: `offscreen run cargo test ... live_view -- --ignored --nocapture`.
    #[cfg(windows)]
    #[test]
    #[ignore = "opens a browser window"]
    fn the_engines_window_is_drawn_without_the_page_noticing() {
        use std::time::{Duration, Instant};

        let engine = crate::runtime_binary_path_for_tests().unwrap();
        let dir = tempfile::tempdir().unwrap();
        // Green until anything a page can observe happens to its window, red from then on.
        let page = "data:text/html,<body style='background:rgb(0,200,0)'><script>\
            setTimeout(()=>{for(const e of ['blur','focus','resize','visibilitychange','beforeprint'])\
            for(const t of [window,document])t.addEventListener(e,\
            ()=>document.body.style.background='rgb(200,0,0)')},2500)</script>";
        let mut browser = std::process::Command::new(engine)
            .arg(format!("--user-data-dir={}", dir.path().display()))
            .args([
                "--no-first-run",
                "--window-size=900,700",
                "--disable-features=AutofillAiWalletPrivatePasses,AutofillAmbientAutofill",
            ])
            .arg(page)
            .spawn()
            .unwrap();
        let pid = browser.id();
        let started = Instant::now();
        while win::view(pid, None).unwrap() == LiveView::NoWindow
            && started.elapsed() < Duration::from_secs(40)
        {
            std::thread::sleep(Duration::from_millis(250));
        }
        std::thread::sleep(Duration::from_secs(5));
        let mut took = Vec::new();
        let mut centre = [0u8; 3];
        for _ in 0..10 {
            let at = Instant::now();
            let shot = win::view(pid, None).unwrap();
            took.push(at.elapsed());
            let LiveView::Picture { url, .. } = shot else {
                let _ = browser.kill();
                panic!("no picture of the window: {shot:?}");
            };
            use base64::Engine;
            let file = base64::engine::general_purpose::STANDARD
                .decode(url.strip_prefix("data:image/png;base64,").unwrap())
                .unwrap();
            let mut reader = png::Decoder::new(file.as_slice()).read_info().unwrap();
            let mut rgb = vec![0; reader.output_buffer_size()];
            let info = reader.next_frame(&mut rgb).unwrap();
            let at = ((info.height * 3 / 4) * info.width + info.width / 2) as usize * 3;
            centre.copy_from_slice(&rgb[at..at + 3]);
            std::thread::sleep(Duration::from_millis(100));
        }
        let found = win::browser_of(dir.path());
        let _ = browser.kill();
        let _ = browser.wait();
        took.sort();
        assert_eq!(found, Some(pid), "the browser is found by its folder");
        println!(
            "median {:?}, slowest {:?}, pixel {centre:?}",
            took[5], took[9]
        );
        assert!(centre[1] > 150 && centre[0] < 60, "pixel {centre:?}");
    }
}
