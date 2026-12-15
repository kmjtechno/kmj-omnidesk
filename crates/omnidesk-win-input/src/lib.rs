//! Isolated Windows `SendInput` adapter for KMJ `OmniDesk`.
//!
//! Kept in its own minimal crate so the rest of the workspace retains
//! `unsafe_code = "forbid"`. Every Win32 FFI call here is bounded and
//! only invoked after `AuthorizedInputDispatcher` validates the session.

/// Normalizes pixel coordinates `(x, y)` on a `width x height` desktop into
/// Windows `MOUSEEVENTF_ABSOLUTE` `(0..=65535)` coordinates.
#[must_use]
pub fn normalize_absolute(x: i32, y: i32, width: i32, height: i32) -> (i32, i32) {
    let w = i64::from(width.max(1));
    let h = i64::from(height.max(1));
    let cx = i64::from(x.clamp(0, width.saturating_sub(1)));
    let cy = i64::from(y.clamp(0, height.saturating_sub(1)));
    let nx = ((cx * 65_535) / w.max(1)).clamp(0, 65_535);
    let ny = ((cy * 65_535) / h.max(1)).clamp(0, 65_535);
    #[allow(clippy::cast_possible_truncation)]
    (nx as i32, ny as i32)
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod win32 {
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBD_EVENT_FLAGS, KEYBDINPUT,
        KEYEVENTF_KEYUP, MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP,
        MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN,
        MOUSEEVENTF_RIGHTUP, MOUSEINPUT, SendInput, VIRTUAL_KEY,
    };
    use windows::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN};

    /// Moves the Windows cursor to pixel coordinates `(x, y)`.
    ///
    /// # Errors
    /// Returns `false` if `SendInput` did not inject the event.
    #[must_use]
    pub fn move_pointer(x: i32, y: i32) -> bool {
        // SAFETY: `GetSystemMetrics` takes valid integer metric constants and has no pointer args.
        let (sw, sh) = unsafe { (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)) };
        let (dx, dy) = super::normalize_absolute(x, y, sw, sh);
        send_mouse(dx, dy, MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE)
    }

    /// Presses or releases mouse button `1` (left), `2` (right), or `3` (middle).
    #[must_use]
    pub fn mouse_button(button: u8, pressed: bool) -> bool {
        let flag = match (button, pressed) {
            (1, true) => MOUSEEVENTF_LEFTDOWN,
            (1, false) => MOUSEEVENTF_LEFTUP,
            (2, true) => MOUSEEVENTF_RIGHTDOWN,
            (2, false) => MOUSEEVENTF_RIGHTUP,
            (3, true) => MOUSEEVENTF_MIDDLEDOWN,
            (3, false) => MOUSEEVENTF_MIDDLEUP,
            _ => return false,
        };
        send_mouse(0, 0, flag)
    }

    /// Injects a virtual key press or release (`key_code` is a Win32 `VK_*` code).
    #[must_use]
    pub fn key_event(key_code: u16, pressed: bool) -> bool {
        let input = INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: VIRTUAL_KEY(key_code),
                    wScan: 0,
                    dwFlags: if pressed {
                        KEYBD_EVENT_FLAGS::default()
                    } else {
                        KEYEVENTF_KEYUP
                    },
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        let size = i32::try_from(std::mem::size_of::<INPUT>()).unwrap_or(0);
        // SAFETY: `[input]` is a valid initialized `INPUT` slice with exact element size.
        unsafe { SendInput(&[input], size) == 1 }
    }

    fn send_mouse(
        dx: i32,
        dy: i32,
        flags: windows::Win32::UI::Input::KeyboardAndMouse::MOUSE_EVENT_FLAGS,
    ) -> bool {
        let input = INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx,
                    dy,
                    mouseData: 0,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        let size = i32::try_from(std::mem::size_of::<INPUT>()).unwrap_or(0);
        // SAFETY: `[input]` is a valid initialized `INPUT` slice with exact element size.
        unsafe { SendInput(&[input], size) == 1 }
    }
}

#[cfg(not(windows))]
mod win32 {
    #[must_use]
    pub const fn move_pointer(_x: i32, _y: i32) -> bool {
        false
    }
    #[must_use]
    pub const fn mouse_button(_button: u8, _pressed: bool) -> bool {
        false
    }
    #[must_use]
    pub const fn key_event(_key_code: u16, _pressed: bool) -> bool {
        false
    }
}

pub use win32::{key_event, mouse_button, move_pointer};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_absolute_clamps_to_screen_bounds() {
        assert_eq!(normalize_absolute(0, 0, 1920, 1080), (0, 0));
        let (max_x, max_y) = normalize_absolute(5000, 5000, 1920, 1080);
        assert!(max_x > 65_000 && max_x <= 65_535);
        assert!(max_y > 65_000 && max_y <= 65_535);
        assert_eq!(normalize_absolute(-10, -20, 1920, 1080), (0, 0));
    }
}
