//! Window geometry for the desktop shell.
//!
//! Every consumer -- the renderer, the pointer hit test, and the keyboard
//! navigation order -- resolves positions through this module. When the
//! layout lived inline in the renderer, the hit test kept its own copy of the
//! arithmetic: the two agreed until the first visual change, at which point a
//! click landed somewhere other than the thing drawn under the cursor. A
//! layout that exists twice is a layout that will disagree.

/// Every dimension the shell draws, in one place.
///
/// Fields are `usize` because they are consumed as pixel offsets. The
/// conversion from a measured design is `usize::try_from(...).unwrap_or(0)`,
/// which is total; there is no path where a value is out of range by
/// construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShellLayout {
    /// Height of the window title bar and primary navigation strip.
    pub top_bar_height: usize,
    /// Height of the content region above the footer.
    pub content_height: usize,
    /// Height of the footer strip.
    pub footer_height: usize,
    /// Left edge of the main content column.
    pub content_x: usize,
    /// Width of the main content column, excluding the side panel.
    pub content_width: usize,
    /// Left edge of the trailing side panel.
    pub panel_x: usize,
    /// Width of the trailing side panel.
    pub panel_width: usize,
    /// Height of a single device row.
    pub row_height: usize,
    /// Left inset shared by every text-bearing region.
    pub gutter: usize,
}

/// Below this width the shell cannot show both the content column and the side
/// panel without the text becoming unreadable, so it draws the content column
/// alone and drops the panel.
const NARROW_SHELL_WIDTH: usize = 720;

/// Below this height there is no room for the top bar, one device row, and the
/// footer.
const SHORT_SHELL_HEIGHT: usize = 220;

impl ShellLayout {
    /// Resolves the layout for a window of the given size.
    ///
    /// Returns `None` when the window is too small to draw anything useful;
    /// callers treat that as "render nothing" rather than as an error, so a
    /// window dragged to a tiny size shows an empty frame instead of
    /// overlapping text.
    #[must_use]
    pub fn for_window(width: usize, height: usize) -> Option<Self> {
        if width < 360 || height < SHORT_SHELL_HEIGHT {
            return None;
        }

        let gutter = 28;
        let top_bar_height = 68;
        let footer_height = 42;
        let row_height = 58;

        // The content column takes whatever the panel does not, floored so the
        // device labels keep a usable width on a small window.
        let panel_width = if width >= NARROW_SHELL_WIDTH {
            (width * 3 / 10).clamp(240, 380)
        } else {
            0
        };
        let content_x = gutter;
        let content_width = width
            .saturating_sub(gutter)
            .saturating_sub(panel_width)
            .saturating_sub(if panel_width == 0 { gutter } else { gutter * 2 });

        // Never let the column collapse to nothing on a window that passed the
        // narrow check: a zero-width column still reports hit targets.
        let content_width = content_width.max(200);
        let panel_x = content_x
            .saturating_add(content_width)
            .saturating_add(gutter);

        Some(Self {
            top_bar_height,
            content_height: height.saturating_sub(top_bar_height + footer_height),
            footer_height,
            content_x,
            content_width,
            panel_x,
            panel_width,
            row_height,
            gutter,
        })
    }

    /// Whether the trailing side panel is drawn at all.
    #[must_use]
    pub const fn shows_panel(&self) -> bool {
        self.panel_width > 0
    }

    /// Top edge of the first device row, below the content header.
    #[must_use]
    pub const fn first_row_y(&self) -> usize {
        self.top_bar_height + 246
    }

    /// How many device rows fit in the content column without scrolling.
    #[must_use]
    pub const fn visible_rows(&self) -> usize {
        // content_height already excludes the footer. Subtracting it again
        // would hide a device row even when that row fully fits above it.
        let header = self.first_row_y().saturating_sub(self.top_bar_height);
        self.content_height.saturating_sub(header) / self.row_height
    }
}

/// Initial desktop size fitted to the available physical monitor.
///
/// Winit's initial size is in logical pixels. A 1280 logical-pixel window
/// does not fit on a 1024-pixel hosted display, and `PrintWindow` can then
/// capture an unpainted right-hand region rather than the inspector. Leave
/// physical room for non-client borders, a taskbar, and OS window placement.
/// This affects only the initial window size; normal user resizing remains
/// available and the narrow shell is the explicit responsive fallback.
#[must_use]
pub fn initial_window_inner_size(monitor: Option<(u32, u32, f64)>) -> (f64, f64) {
    const PREFERRED_WIDTH: f64 = 1672.0;
    const PREFERRED_HEIGHT: f64 = 941.0;
    let Some((physical_width, physical_height, scale_factor)) = monitor else {
        return (PREFERRED_WIDTH, PREFERRED_HEIGHT);
    };
    if !scale_factor.is_finite() || scale_factor <= 0.0 {
        return (PREFERRED_WIDTH, PREFERRED_HEIGHT);
    }

    let usable_width = f64::from(physical_width.saturating_sub(56));
    let usable_height = f64::from(physical_height.saturating_sub(84));
    (
        (usable_width / scale_factor).clamp(360.0, PREFERRED_WIDTH),
        (usable_height / scale_factor).clamp(220.0, PREFERRED_HEIGHT),
    )
}

/// Keep a newly opened native window within the target monitor.
///
/// A window smaller than a display can still extend off-screen when the
/// operating system chooses a large initial position offset.
#[must_use]
pub const fn initial_window_origin(monitor_left: i32, monitor_top: i32) -> (i32, i32) {
    (
        monitor_left.saturating_add(8),
        monitor_top.saturating_add(8),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approved_v7_artboard_scales_without_hitbox_drift() {
        assert!(PremiumViewportFit::for_window(1672, 941).is_none());
        assert!(PremiumViewportFit::for_window(1024, 768).is_none());
        assert!(PremiumViewportFit::for_window(1200, 800).is_none());
        let fitted = PremiumViewportFit::for_window(1440, 900).expect("laptop fit");
        assert_eq!(
            (fitted.x, fitted.y, fitted.width, fitted.height),
            (0, 45, 1440, 810)
        );
        assert_eq!(fitted.artboard_point(0, 45), Some((0, 0)));
        assert_eq!(fitted.artboard_point(1439, 854), Some((1670, 939)));
        assert_eq!(fitted.artboard_point(200, 0), None);
        assert_eq!(fitted.artboard_point(200, 899), None);
        let wide = PremiumViewportFit::for_window(1920, 1080).expect("wide fit");
        assert_eq!(
            (wide.x, wide.y, wide.width, wide.height),
            (1, 0, 1918, 1080)
        );
        assert!(wide.artboard_point(100, 10).is_some());
    }

    #[test]
    fn native_window_placement_keeps_its_monitor_origin() {
        assert_eq!(initial_window_origin(0, 0), (8, 8));
        assert_eq!(initial_window_origin(-1920, 0), (-1912, 8));
        assert_eq!(
            initial_window_origin(i32::MAX, i32::MAX),
            (i32::MAX, i32::MAX)
        );
    }

    #[test]
    fn initial_window_fits_a_small_physical_monitor() {
        let (width, height) = initial_window_inner_size(Some((1024, 768, 1.0)));
        assert_eq!((width, height), (968.0, 684.0));
        assert!(width + 56.0 <= 1024.0);
        assert!(height + 84.0 <= 768.0);
        // A small monitor uses the compact fallback rather than clipping the
        // locked four-column dashboard beyond the visible screen.
        assert!(LockedDashboardLayout::for_window(968, 684).is_none());
        assert!(ShellLayout::for_window(968, 684).is_some());
    }

    #[test]
    fn initial_window_respects_dpi_and_preferred_desktop_size() {
        assert_eq!(initial_window_inner_size(None), (1672.0, 941.0));
        assert_eq!(
            initial_window_inner_size(Some((1920, 1080, 1.0))),
            (1672.0, 941.0)
        );
        assert_eq!(
            initial_window_inner_size(Some((1024, 768, 1.25))),
            (774.4, 547.2)
        );
        let (width, height) = initial_window_inner_size(Some((2560, 1440, 2.0)));
        assert_eq!((width, height), (1252.0, 678.0));
        assert!(width.mul_add(2.0, 56.0) <= 2560.0);
        assert!(height.mul_add(2.0, 84.0) <= 1440.0);
    }

    #[test]
    fn invalid_monitor_scale_does_not_break_native_startup() {
        for scale in [0.0, -1.0, f64::NAN, f64::INFINITY] {
            assert_eq!(
                initial_window_inner_size(Some((1024, 768, scale))),
                (1672.0, 941.0)
            );
        }
    }

    #[test]
    fn refuses_to_lay_out_a_window_too_small_to_read() {
        assert!(ShellLayout::for_window(0, 0).is_none());
        assert!(ShellLayout::for_window(359, 800).is_none());
        assert!(ShellLayout::for_window(1200, 219).is_none());
        assert!(ShellLayout::for_window(360, 220).is_some());
    }

    #[test]
    fn wide_shell_reserves_a_panel_and_keeps_the_column_usable() {
        let layout = ShellLayout::for_window(1200, 800).expect("laid out");
        assert!(layout.shows_panel());
        assert!(
            layout.content_width >= 200,
            "content column collapsed to {}",
            layout.content_width
        );
        assert!(layout.panel_x > layout.content_x);
        assert!(
            layout.panel_x + layout.panel_width <= 1200,
            "panel runs past the window edge"
        );
    }

    #[test]
    fn narrow_shell_drops_the_panel_rather_than_squeezing_both() {
        let layout = ShellLayout::for_window(700, 800).expect("laid out");
        assert!(!layout.shows_panel());
        assert!(layout.content_width >= 200);
    }

    #[test]
    fn compact_shell_shows_every_full_row_above_the_footer() {
        let layout = ShellLayout::for_window(700, 800).expect("laid out");
        assert_eq!(layout.first_row_y(), 314);
        // 800 - 42 (footer) - 314 (first row) = 444 pixels: seven full
        // 58-pixel rows fit. The old double-footer subtraction showed six.
        assert_eq!(layout.visible_rows(), 7);
        assert_eq!(
            layout.first_row_y() + layout.visible_rows() * layout.row_height,
            720
        );
    }

    #[test]
    fn compact_visible_row_count_is_maximal_without_footer_overlap() {
        for height in [220, 300, 371, 372, 400, 600, 800, 1080] {
            let layout = ShellLayout::for_window(700, height).expect("laid out");
            let content_bottom = layout.top_bar_height + layout.content_height;
            let first = layout.first_row_y();
            let count = layout.visible_rows();
            if content_bottom < first {
                assert_eq!(count, 0);
                continue;
            }
            let rows_bottom = first + count * layout.row_height;
            assert!(rows_bottom <= content_bottom);
            assert!(content_bottom - rows_bottom < layout.row_height);
        }
    }

    #[test]
    fn regions_never_overlap() {
        for width in [400, 700, 900, 1366, 1920, 2560] {
            let layout = ShellLayout::for_window(width, 800).expect("laid out");
            assert!(layout.top_bar_height < layout.content_height + layout.top_bar_height);
            assert!(layout.footer_height > 0);
            if layout.shows_panel() {
                assert!(
                    layout.panel_x >= layout.content_x + layout.content_width,
                    "panel at {} overlaps column ending at {}",
                    layout.panel_x,
                    layout.content_x + layout.content_width
                );
            }
        }
    }
}

/// Fixed design-space width for the immutable owner-approved V7 artboard.
pub const V7_ART_WIDTH: usize = 1672;
/// Fixed design-space height for the immutable owner-approved V7 artboard.
pub const V7_ART_HEIGHT: usize = 941;

/// One proportional transform shared by renderer, pointer handling and the
/// Windows caption controls. This avoids P520 high-DPI/resized-window drift.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PremiumViewportFit {
    pub x: usize,
    pub y: usize,
    pub width: usize,
    pub height: usize,
}

impl PremiumViewportFit {
    /// Keep readable native fallback under 1280x720. Exact reference size
    /// stays unscaled; all other practical desktop sizes letterbox rather
    /// than stretching the owner's locked typography or UI coordinates.
    #[must_use]
    pub const fn for_window(width: usize, height: usize) -> Option<Self> {
        if width < 1280 || height < 720 || (width == V7_ART_WIDTH && height == V7_ART_HEIGHT) {
            return None;
        }
        let (draw_width, draw_height) =
            if width.saturating_mul(V7_ART_HEIGHT) <= height.saturating_mul(V7_ART_WIDTH) {
                (width, width.saturating_mul(V7_ART_HEIGHT) / V7_ART_WIDTH)
            } else {
                (height.saturating_mul(V7_ART_WIDTH) / V7_ART_HEIGHT, height)
            };
        if draw_width == 0 || draw_height == 0 {
            return None;
        }
        Some(Self {
            x: width.saturating_sub(draw_width) / 2,
            y: height.saturating_sub(draw_height) / 2,
            width: draw_width,
            height: draw_height,
        })
    }

    /// Map a physical client-area click into the exact V7 design coordinate.
    /// All letterboxed margins reject input, including remote-connect.
    #[must_use]
    pub fn artboard_point(self, x: usize, y: usize) -> Option<(usize, usize)> {
        let local_x = x.checked_sub(self.x)?;
        let local_y = y.checked_sub(self.y)?;
        if local_x >= self.width || local_y >= self.height {
            return None;
        }
        Some((
            local_x.saturating_mul(V7_ART_WIDTH) / self.width,
            local_y.saturating_mul(V7_ART_HEIGHT) / self.height,
        ))
    }
}

/// Pixel-space rectangle shared by the visual and input layers of the locked
/// four-column dashboard. Draw and hit-test code must not duplicate offsets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DashboardRect {
    pub x: usize,
    pub y: usize,
    pub width: usize,
    pub height: usize,
}

impl DashboardRect {
    #[must_use]
    pub const fn contains(self, x: usize, y: usize) -> bool {
        x >= self.x
            && y >= self.y
            && x < self.x.saturating_add(self.width)
            && y < self.y.saturating_add(self.height)
    }
}

/// Owner-approved V7 premium dashboard at full desktop resolution.
///
/// The single source of truth for render, pointer and keyboard/action geometry
/// is this struct. Previous 1419x611 lock remains the responsive fallback
/// until V7's laptop/compact acceptance campaign passes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PremiumDashboardLayout {
    pub header_height: usize,
    pub navigation: DashboardRect,
    pub hero: DashboardRect,
    pub share: DashboardRect,
    pub connect: DashboardRect,
    pub features: DashboardRect,
    pub devices: DashboardRect,
    pub sessions: DashboardRect,
    pub license: DashboardRect,
    pub health: DashboardRect,
    pub quick_actions: DashboardRect,
    pub footer: DashboardRect,
}

impl PremiumDashboardLayout {
    #[must_use]
    pub fn for_window(width: usize, height: usize) -> Option<Self> {
        // The approved source is a 1672x941 artboard. Use the legacy
        // responsive layout when there is insufficient usable space.
        // Retain the V7 hierarchy on standard 1440x900 laptop viewports.
        // Truly compact windows still use the existing readable fallback.
        if width < 1420 || height < 850 {
            return None;
        }
        // Measured panel outlines from the immutable approved 1672x941 master.
        // Scale endpoints together so shared render/input rectangles retain gaps.
        let rect = |x: usize, y: usize, w: usize, h: usize| DashboardRect {
            x: x.saturating_mul(width) / V7_ART_WIDTH,
            y: y.saturating_mul(height) / V7_ART_HEIGHT,
            width: (x + w).saturating_mul(width) / V7_ART_WIDTH
                - x.saturating_mul(width) / V7_ART_WIDTH,
            height: (y + h).saturating_mul(height) / V7_ART_HEIGHT
                - y.saturating_mul(height) / V7_ART_HEIGHT,
        };
        Some(Self {
            header_height: 70 * height / V7_ART_HEIGHT,
            navigation: rect(0, 70, 263, 871),
            hero: rect(263, 70, 1027, 179),
            share: rect(284, 253, 503, 269),
            connect: rect(808, 253, 468, 269),
            features: rect(284, 539, 1002, 102),
            devices: rect(285, 658, 505, 197),
            sessions: rect(809, 658, 477, 197),
            license: rect(1303, 103, 354, 205),
            health: rect(1303, 326, 354, 195),
            quick_actions: rect(1303, 539, 354, 316),
            footer: rect(285, 873, 1372, 59),
        })
    }

    #[must_use]
    pub const fn nav_row(&self, index: usize) -> DashboardRect {
        DashboardRect {
            x: self.navigation.x + 8,
            y: self.navigation.y + 38 + index.saturating_mul(49),
            width: self.navigation.width.saturating_sub(8),
            height: 48,
        }
    }

    #[must_use]
    pub const fn local_id_input(&self) -> DashboardRect {
        DashboardRect {
            x: self.share.x + 28,
            y: self.share.y + 90,
            width: self.share.width.saturating_sub(48),
            height: 40,
        }
    }
    #[must_use]
    pub const fn host_password_input(&self) -> DashboardRect {
        DashboardRect {
            x: self.share.x + 28,
            y: self.share.y + 162,
            width: self.share.width.saturating_sub(97),
            height: 40,
        }
    }
    #[must_use]
    pub const fn header_button(width: usize, index: usize) -> DashboardRect {
        let (offset, button_width) = match index {
            0 => (362, 48),
            1 => (298, 44),
            2 => (236, 44),
            3 => (154, 44),
            4 => (104, 44),
            _ => (52, 44),
        };
        DashboardRect {
            x: width.saturating_sub(offset),
            y: 8,
            width: button_width,
            height: 50,
        }
    }
    #[must_use]
    pub const fn information_close(&self) -> DashboardRect {
        DashboardRect {
            x: self.features.x + self.features.width - 48,
            y: self.share.y + 18,
            width: 30,
            height: 30,
        }
    }
    #[must_use]
    pub const fn license_button(&self) -> DashboardRect {
        DashboardRect {
            x: self.license.x + 18,
            y: self.license.y + 160,
            width: self.license.width - 36,
            height: 35,
        }
    }
    #[must_use]
    pub const fn view_all_button(&self, sessions: bool) -> DashboardRect {
        let card = if sessions {
            self.sessions
        } else {
            self.devices
        };
        DashboardRect {
            x: card.x + card.width - 100,
            y: card.y + 6,
            width: 82,
            height: 30,
        }
    }
    #[must_use]
    pub const fn remote_id_copy(&self) -> DashboardRect {
        let field = self.remote_id_input();
        DashboardRect {
            x: field.x + field.width - 42,
            y: field.y,
            width: 42,
            height: field.height,
        }
    }
    #[must_use]
    pub const fn local_id_copy(&self) -> DashboardRect {
        DashboardRect {
            x: self.share.x + self.share.width - 66,
            y: self.share.y + 90,
            width: 46,
            height: 40,
        }
    }

    #[must_use]
    pub const fn host_password_copy(&self) -> DashboardRect {
        let input = self.host_password_input();
        DashboardRect {
            x: input.x + input.width - 74,
            y: input.y,
            width: 30,
            height: input.height,
        }
    }

    #[must_use]
    pub const fn host_password_eye(&self) -> DashboardRect {
        let input = self.host_password_input();
        DashboardRect {
            x: input.x + input.width - 40,
            y: input.y,
            width: 28,
            height: input.height,
        }
    }

    #[must_use]
    pub const fn host_password_refresh(&self) -> DashboardRect {
        DashboardRect {
            x: self.share.x + self.share.width - 63,
            y: self.share.y + 162,
            width: 42,
            height: 40,
        }
    }

    #[must_use]
    pub const fn remote_control_toggle(&self) -> DashboardRect {
        DashboardRect {
            x: self.share.x + 28,
            y: self.share.y + 224,
            width: 48,
            height: 25,
        }
    }

    #[must_use]
    pub const fn remote_password_input(&self) -> DashboardRect {
        DashboardRect {
            x: self.connect.x + 28,
            y: self.connect.y + 162,
            width: self.connect.width.saturating_sub(48),
            height: 40,
        }
    }

    #[must_use]
    pub const fn remote_password_eye(&self) -> DashboardRect {
        let input = self.remote_password_input();
        DashboardRect {
            x: input.x + input.width - 39,
            y: input.y,
            width: 28,
            height: input.height,
        }
    }

    #[must_use]
    pub const fn remote_id_input(&self) -> DashboardRect {
        DashboardRect {
            x: self.connect.x + 28,
            y: self.connect.y + 90,
            width: self.connect.width.saturating_sub(48),
            height: 40,
        }
    }

    #[must_use]
    pub const fn remote_connect_button(&self) -> DashboardRect {
        DashboardRect {
            x: self.connect.x + 28,
            y: self.connect.y + 215,
            width: self.connect.width.saturating_sub(48),
            height: 40,
        }
    }

    #[must_use]
    pub const fn device_row(&self, index: usize) -> DashboardRect {
        DashboardRect {
            x: self.devices.x + 13,
            y: self.devices.y + 56 + index.saturating_mul(47),
            width: self.devices.width.saturating_sub(26),
            height: 40,
        }
    }

    #[must_use]
    pub const fn permission_button(&self, index: usize) -> DashboardRect {
        DashboardRect {
            x: self.share.x + 28 + index.saturating_mul(300),
            y: self.devices.y + self.devices.height - 64,
            width: 280,
            height: 40,
        }
    }

    #[must_use]
    pub fn session_button(&self, index: usize, count: usize) -> DashboardRect {
        let count = count.max(1);
        let gap = 12;
        let width = self.features.width.saturating_sub(56 + gap * (count - 1)) / count;
        DashboardRect {
            x: self.features.x + 28 + index * (width + gap),
            y: self.devices.y + self.devices.height - 64,
            width,
            height: 40,
        }
    }

    #[must_use]
    pub const fn quick_action_button(&self, index: usize) -> DashboardRect {
        let columns = 3;
        let col = index % columns;
        let row = index / columns;
        let cell_width = (self.quick_actions.width - 32) / columns;
        DashboardRect {
            x: self.quick_actions.x + 16 + col * cell_width,
            y: self.quick_actions.y + 63 + row * 112,
            width: cell_width.saturating_sub(8),
            height: 86,
        }
    }

    #[must_use]
    pub const fn feature_tile_rect(&self, index: usize) -> DashboardRect {
        let gap = 8;
        let tile_width = self.features.width.saturating_sub(gap * 6) / 7;
        DashboardRect {
            x: self.features.x + index * (tile_width + gap),
            y: self.features.y,
            width: tile_width,
            height: self.features.height,
        }
    }

    #[must_use]
    pub const fn recent_session_row(&self, index: usize) -> DashboardRect {
        DashboardRect {
            x: self.sessions.x + 16,
            y: self.sessions.y + 54 + index.saturating_mul(56),
            width: self.sessions.width.saturating_sub(32),
            height: 50,
        }
    }
}

#[cfg(test)]
mod premium_v7_tests {
    use super::*;

    #[test]
    fn owner_artboard_geometry_is_nonoverlapping() {
        let premium = PremiumDashboardLayout::for_window(1672, 941).expect("V7 desktop");
        assert_eq!(premium.header_height, 70);
        assert_eq!(premium.hero.y, 70);
        assert_eq!(premium.navigation.width, 263);
        assert_eq!(premium.hero.x, 263);
        assert_eq!(premium.hero.height, 179);
        assert_eq!(premium.share.x, 284);
        assert_eq!(premium.license.x, 1303);
        assert_eq!(premium.share.width, 503);
        assert_eq!(premium.connect.x, 808);
        assert_eq!(premium.connect.width, 468);
        assert_eq!(premium.footer.x, 285);
        assert_eq!(premium.footer.width, 1372);
        // The approved hero meets the 263px sidebar edge exactly.
        // Active card controls remain entirely outside the nav column.
        assert_eq!(premium.hero.x, premium.navigation.width);
        assert_eq!(premium.share.y, premium.connect.y);
        assert!(premium.share.x + premium.share.width < premium.connect.x);
        assert!(premium.connect.x + premium.connect.width < premium.license.x);
        assert!(premium.hero.y + premium.hero.height < premium.share.y);
        assert!(premium.share.y + premium.share.height < premium.features.y);
        assert!(premium.features.y + premium.features.height < premium.devices.y);
        assert!(premium.devices.y + premium.devices.height < premium.footer.y);
        assert!(premium.local_id_copy().contains(
            premium.local_id_copy().x + 12,
            premium.local_id_copy().y + 12,
        ));
        assert!(PremiumDashboardLayout::for_window(1280, 720).is_none());
        let laptop = PremiumDashboardLayout::for_window(1440, 900)
            .expect("laptop must retain V7 rather than legacy four-column UI");
        assert!(laptop.share.x + laptop.share.width < laptop.connect.x);
        assert!(laptop.connect.x + laptop.connect.width < laptop.license.x);
        assert!(laptop.share.y + laptop.share.height < laptop.features.y);
        assert!(laptop.devices.y + laptop.devices.height < laptop.footer.y);
    }
}

/// Canonical 1419x611 user-approved visual reference:
/// nav | devices | remote workspace | status inspector.
///
/// Below the minimum readable dashboard size the existing compact shell
/// is used. This is a deliberate responsive fallback, not clipped columns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockedDashboardLayout {
    pub top_bar_height: usize,
    pub navigation: DashboardRect,
    pub devices: DashboardRect,
    pub viewer: DashboardRect,
    pub inspector: DashboardRect,
    pub remote_screen: DashboardRect,
    pub session_toolbar: DashboardRect,
    pub first_device_row_y: usize,
    pub device_row_step: usize,
}

impl LockedDashboardLayout {
    #[must_use]
    pub fn for_window(width: usize, height: usize) -> Option<Self> {
        if width < 1180 || height < 600 {
            return None;
        }
        let top = 70;
        let navigation_width = (width / 100 * 12).clamp(160, 198);
        let devices_width = (width / 100 * 19).clamp(238, 315);
        let inspector_width = (width / 100 * 20).clamp(254, 320);
        let nav = DashboardRect {
            x: 4,
            y: top + 4,
            width: navigation_width,
            height: height - top - 10,
        };
        let devices = DashboardRect {
            x: nav.x + nav.width + 6,
            y: nav.y,
            width: devices_width,
            height: nav.height,
        };
        let inspector = DashboardRect {
            x: width - inspector_width - 6,
            y: nav.y,
            width: inspector_width,
            height: nav.height,
        };
        let viewer_x = devices.x + devices.width + 6;
        let viewer_width = inspector.x.saturating_sub(viewer_x + 6);
        if viewer_width < 350 {
            return None;
        }
        let viewer = DashboardRect {
            x: viewer_x,
            y: nav.y,
            width: viewer_width,
            height: nav.height,
        };
        let toolbar_y = viewer.y + viewer.height - 76;
        let remote_screen = DashboardRect {
            x: viewer.x + 10,
            y: viewer.y + 62,
            width: viewer.width - 20,
            height: viewer.height.saturating_sub(150),
        };
        let session_toolbar = DashboardRect {
            x: viewer.x + 10,
            y: toolbar_y,
            width: viewer.width - 20,
            height: 58,
        };
        Some(Self {
            top_bar_height: top,
            navigation: nav,
            devices,
            viewer,
            inspector,
            remote_screen,
            session_toolbar,
            first_device_row_y: devices.y + 93,
            device_row_step: 55,
        })
    }

    #[must_use]
    pub const fn device_row(&self, index: usize) -> DashboardRect {
        DashboardRect {
            x: self.devices.x + 8,
            y: self.first_device_row_y + index.saturating_mul(self.device_row_step),
            width: self.devices.width.saturating_sub(16),
            height: 49,
        }
    }

    #[must_use]
    pub fn permission_button(&self, index: usize) -> DashboardRect {
        DashboardRect {
            x: self.remote_screen.x + 18,
            y: self.remote_screen.y + 125 + index.saturating_mul(62),
            width: self.remote_screen.width.saturating_sub(36).min(240),
            height: 48,
        }
    }

    #[must_use]
    pub fn session_button(&self, index: usize, count: usize) -> DashboardRect {
        let count = count.max(1);
        let item_width = self.session_toolbar.width / count;
        DashboardRect {
            x: self.session_toolbar.x + index.saturating_mul(item_width) + 3,
            y: self.session_toolbar.y + 5,
            width: item_width.saturating_sub(6),
            height: self.session_toolbar.height - 10,
        }
    }

    #[must_use]
    pub const fn nav_tab_rect(&self, index: usize) -> DashboardRect {
        DashboardRect {
            x: self.navigation.x + 6,
            y: self.navigation.y + 9 + index.saturating_mul(44),
            width: self.navigation.width.saturating_sub(12),
            height: 36,
        }
    }

    #[must_use]
    pub const fn filter_all_rect(&self) -> DashboardRect {
        DashboardRect {
            x: self.devices.x + 15,
            y: self.devices.y + 70,
            width: 45,
            height: 22,
        }
    }

    #[must_use]
    pub const fn filter_online_rect(&self) -> DashboardRect {
        DashboardRect {
            x: self.devices.x + 68,
            y: self.devices.y + 70,
            width: 65,
            height: 22,
        }
    }

    #[must_use]
    pub const fn filter_offline_rect(&self) -> DashboardRect {
        DashboardRect {
            x: self.devices.x + 140,
            y: self.devices.y + 70,
            width: 70,
            height: 22,
        }
    }

    #[must_use]
    pub const fn settings_button_rect(&self, window_width: usize) -> DashboardRect {
        DashboardRect {
            x: window_width.saturating_sub(194),
            y: 20,
            width: 90,
            height: 30,
        }
    }

    #[must_use]
    pub const fn your_id_card_rect(&self) -> DashboardRect {
        DashboardRect {
            x: self.remote_screen.x + 18,
            y: self.remote_screen.y + 18,
            width: self.remote_screen.width.saturating_sub(36),
            height: 94,
        }
    }

    #[must_use]
    pub const fn your_id_copy_btn_rect(&self) -> DashboardRect {
        let card = self.your_id_card_rect();
        DashboardRect {
            x: card.x + card.width.saturating_sub(116),
            y: card.y + 46,
            width: 100,
            height: 34,
        }
    }

    #[must_use]
    pub const fn remote_id_card_rect(&self) -> DashboardRect {
        DashboardRect {
            x: self.remote_screen.x + 18,
            y: self.remote_screen.y + 126,
            width: self.remote_screen.width.saturating_sub(36),
            height: 104,
        }
    }

    #[must_use]
    pub const fn remote_id_input_rect(&self) -> DashboardRect {
        let card = self.remote_id_card_rect();
        DashboardRect {
            x: card.x + 16,
            y: card.y + 50,
            width: card.width.saturating_sub(146),
            height: 38,
        }
    }

    #[must_use]
    pub const fn remote_id_connect_btn_rect(&self) -> DashboardRect {
        let input = self.remote_id_input_rect();
        DashboardRect {
            x: input.x + input.width + 10,
            y: input.y,
            width: 104,
            height: 38,
        }
    }

    #[must_use]
    pub const fn help_button_rect(&self, window_width: usize) -> DashboardRect {
        DashboardRect {
            x: window_width.saturating_sub(100),
            y: 20,
            width: 80,
            height: 30,
        }
    }
}

#[cfg(test)]
mod locked_dashboard_tests {
    use super::*;

    #[test]
    fn matches_locked_four_column_hierarchy() {
        let l = LockedDashboardLayout::for_window(1419, 611).unwrap();
        assert!(l.navigation.x + l.navigation.width < l.devices.x);
        assert!(l.devices.x + l.devices.width < l.viewer.x);
        assert!(l.viewer.x + l.viewer.width < l.inspector.x);
        assert!(l.inspector.x + l.inspector.width <= 1419);
        assert!(l.remote_screen.y >= l.viewer.y);
        assert!(l.session_toolbar.y > l.remote_screen.y + l.remote_screen.height);
    }

    #[test]
    fn compact_windows_fall_back_instead_of_overlapping_panels() {
        assert!(LockedDashboardLayout::for_window(960, 640).is_none());
        assert!(LockedDashboardLayout::for_window(1419, 560).is_none());
        for (width, height) in [
            (1180, 600),
            (1200, 800),
            (1419, 611),
            (1920, 1080),
            (2560, 1440),
        ] {
            let l = LockedDashboardLayout::for_window(width, height).unwrap();
            assert!(l.viewer.width >= 350);
            assert!(l.inspector.x + l.inspector.width <= width);
            assert!(
                l.device_row(0)
                    .contains(l.device_row(0).x, l.device_row(0).y)
            );
            assert!(!l.device_row(0).contains(l.navigation.x, l.device_row(0).y));
        }
    }

    #[test]
    fn dual_role_cards_geometry_inside_remote_screen() {
        for (width, height) in [(1180, 600), (1419, 611), (1920, 1080), (2560, 1440)] {
            let l = LockedDashboardLayout::for_window(width, height).unwrap();
            let screen = l.remote_screen;
            let your_id = l.your_id_card_rect();
            let copy_btn = l.your_id_copy_btn_rect();
            let remote_id = l.remote_id_card_rect();
            let input = l.remote_id_input_rect();
            let connect_btn = l.remote_id_connect_btn_rect();

            // Both cards are within remote_screen bounds
            assert!(your_id.x >= screen.x);
            assert!(your_id.y >= screen.y);
            assert!(your_id.x + your_id.width <= screen.x + screen.width);
            assert!(your_id.y + your_id.height <= screen.y + screen.height);

            assert!(remote_id.x >= screen.x);
            assert!(remote_id.y >= screen.y);
            assert!(remote_id.x + remote_id.width <= screen.x + screen.width);
            assert!(remote_id.y + remote_id.height <= screen.y + screen.height);

            // Your ID card and Remote ID card do not vertically overlap
            assert!(remote_id.y >= your_id.y + your_id.height);

            // Copy button is inside Your ID card
            assert!(copy_btn.x >= your_id.x);
            assert!(copy_btn.y >= your_id.y);
            assert!(copy_btn.x + copy_btn.width <= your_id.x + your_id.width);
            assert!(copy_btn.y + copy_btn.height <= your_id.y + your_id.height);

            // Input and Connect button are inside Remote ID card
            assert!(input.x >= remote_id.x);
            assert!(input.y >= remote_id.y);
            assert!(input.x + input.width <= remote_id.x + remote_id.width);
            assert!(input.y + input.height <= remote_id.y + remote_id.height);

            assert!(connect_btn.x >= remote_id.x);
            assert!(connect_btn.y >= remote_id.y);
            assert!(connect_btn.x + connect_btn.width <= remote_id.x + remote_id.width);
            assert!(connect_btn.y + connect_btn.height <= remote_id.y + remote_id.height);

            // Input and Connect button do not horizontally overlap
            assert!(connect_btn.x >= input.x + input.width);
        }
    }
}
