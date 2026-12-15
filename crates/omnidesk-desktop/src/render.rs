use ab_glyph::{Font, FontArc, PxScale, ScaleFont, point};
use font8x8::{BASIC_FONTS, UnicodeFonts};
use std::sync::OnceLock;

use crate::{
    LockedDashboardLayout, PresentationModel, ShellLayout,
    brand::official_kmj_mark,
    control_rects_for,
    premium_icons::{self, Icon as PremiumIcon},
};

#[must_use]
pub const fn packed_rgb(rgb: [u8; 3]) -> u32 {
    (rgb[0] as u32) << 16 | (rgb[1] as u32) << 8 | rgb[2] as u32
}

// Read fonts supplied by the operating system: the product does not bundle,
// upload, copy, or redistribute proprietary Windows font files. The existing
// tiny pixel-font renderer remains a deterministic fallback for minimal hosts.
fn native_ui_font() -> Option<&'static FontArc> {
    static FONT: OnceLock<Option<FontArc>> = OnceLock::new();
    FONT.get_or_init(|| {
        #[cfg(windows)]
        let paths: &[&str] = &[
            r"C:\Windows\Fonts\segoeui.ttf",
            r"C:\Windows\Fonts\arial.ttf",
        ];
        #[cfg(target_os = "macos")]
        let paths: &[&str] = &[
            "/System/Library/Fonts/Supplemental/Arial.ttf",
            "/Library/Fonts/Arial.ttf",
        ];
        #[cfg(all(not(windows), not(target_os = "macos")))]
        let paths: &[&str] = &[
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/truetype/liberation2/LiberationSans-Regular.ttf",
        ];
        paths.iter().find_map(|path| {
            std::fs::read(path)
                .ok()
                .and_then(|data| FontArc::try_from_vec(data).ok())
        })
    })
    .as_ref()
}

/// Fade screenshots' decorative crop boundaries into native surfaces.
/// Keep functional UI elements native; never render master sample credentials.
fn feather_decorative_edges(
    rgba: &mut [u8],
    width: usize,
    height: usize,
    left: usize,
    right: usize,
    top: usize,
    bottom: usize,
) {
    if width == 0 || height == 0 || rgba.len() != width.saturating_mul(height).saturating_mul(4) {
        return;
    }
    for y in 0..height {
        let top_alpha = y
            .min(top)
            .saturating_mul(255)
            .checked_div(top)
            .unwrap_or(255);
        let bottom_alpha = height
            .saturating_sub(y + 1)
            .min(bottom)
            .saturating_mul(255)
            .checked_div(bottom)
            .unwrap_or(255);
        for x in 0..width {
            let left_alpha = x
                .min(left)
                .saturating_mul(255)
                .checked_div(left)
                .unwrap_or(255);
            let right_alpha = width
                .saturating_sub(x + 1)
                .min(right)
                .saturating_mul(255)
                .checked_div(right)
                .unwrap_or(255);
            let edge_alpha = left_alpha.min(right_alpha).min(top_alpha).min(bottom_alpha);
            let index = (y * width + x) * 4 + 3;
            let original = usize::from(rgba[index]);
            rgba[index] = u8::try_from((original * edge_alpha + 127) / 255).unwrap_or(u8::MAX);
        }
    }
}

/// The owner-approved 1672x941 screenshot is stored verbatim in Git. Only
/// its decorative hero artwork is cropped into the native UI: the screenshot's
/// synthetic license, passwords, device names and health values are NEVER
/// displayed as runtime values.
fn approved_v7_hero_art() -> Option<&'static (usize, usize, Vec<u8>)> {
    static ART: OnceLock<Option<(usize, usize, Vec<u8>)>> = OnceLock::new();
    ART.get_or_init(|| {
        let master = image::load_from_memory(include_bytes!(
            "../../../docs/design/references/omnidesk-v7-approved-master.png"
        ))
        .ok()?;
        if master.width() != 1672 || master.height() != 941 {
            return None;
        }
        let crop = master.crop_imm(650, 75, 640, 170).into_rgba8();
        let (width, height) = crop.dimensions();
        let (w, h) = (usize::try_from(width).ok()?, usize::try_from(height).ok()?);
        let mut rgba = crop.into_raw();
        feather_decorative_edges(&mut rgba, w, h, 60, 4, 4, 4);
        Some((w, h, rgba))
    })
    .as_ref()
}

/// This source rectangle contains only the approved decorative lower-left
/// red light waves, not nav labels or sample product data.
fn approved_v7_sidebar_wave_art() -> Option<&'static (usize, usize, Vec<u8>)> {
    static ART: OnceLock<Option<(usize, usize, Vec<u8>)>> = OnceLock::new();
    ART.get_or_init(|| {
        let master = image::load_from_memory(include_bytes!(
            "../../../docs/design/references/omnidesk-v7-approved-master.png"
        ))
        .ok()?;
        if master.width() != 1672 || master.height() != 941 {
            return None;
        }
        let crop = master.crop_imm(0, 700, 258, 185).into_rgba8();
        let (width, height) = crop.dimensions();
        let (w, h) = (usize::try_from(width).ok()?, usize::try_from(height).ok()?);
        let mut rgba = crop.into_raw();
        // This crop ends above the reference version label; native version
        // text is painted separately. One feathered layer avoids a rail seam.
        feather_decorative_edges(&mut rgba, w, h, 0, 12, 64, 0);
        Some((w, h, rgba))
    })
    .as_ref()
}

fn native_ui_font_for_scale(scale: usize) -> Option<&'static FontArc> {
    static BOLD: OnceLock<Option<FontArc>> = OnceLock::new();
    if !matches!(scale, 2 | 3 | 5 | 6) {
        return native_ui_font();
    }
    BOLD.get_or_init(|| {
        #[cfg(windows)]
        let paths = [
            r"C:\Windows\Fonts\segoeuib.ttf",
            r"C:\Windows\Fonts\arialbd.ttf",
        ];
        #[cfg(target_os = "macos")]
        let paths = [
            "/System/Library/Fonts/Supplemental/Arial Bold.ttf",
            "/Library/Fonts/Arial Bold.ttf",
        ];
        #[cfg(all(not(windows), not(target_os = "macos")))]
        let paths = [
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
            "/usr/share/fonts/truetype/liberation2/LiberationSans-Bold.ttf",
        ];
        paths.iter().find_map(|p| {
            std::fs::read(p)
                .ok()
                .and_then(|bytes| FontArc::try_from_vec(bytes).ok())
        })
    })
    .as_ref()
    .or_else(native_ui_font)
}

const fn native_text_size(scale: usize) -> f32 {
    // Linux's DejaVu Sans has wider advances than the approved Windows
    // typography. Fit the same reserved columns without changing the
    // Windows sizes, panel geometry, labels, or clipping assertions.
    let (body, heading) = if cfg!(target_os = "linux") {
        (16.0, 19.0)
    } else {
        (19.0, 24.0)
    };
    match scale {
        0 | 1 => body,
        2 | 4 => heading,
        5 => 21.0,
        6 => 30.0,
        _ => 38.0,
    }
}

struct Canvas<'a> {
    pixels: &'a mut [u32],
    width: usize,
    height: usize,
}

impl Canvas<'_> {
    fn fill_rect(&mut self, x: usize, y: usize, rect_width: usize, rect_height: usize, color: u32) {
        let max_x = x.saturating_add(rect_width).min(self.width);
        let max_y = y.saturating_add(rect_height).min(self.height);
        for py in y.min(self.height)..max_y {
            let row = py * self.width;
            for px in x.min(self.width)..max_x {
                self.pixels[row + px] = color;
            }
        }
    }

    fn image_rgba(
        &mut self,
        destination: (usize, usize, usize, usize),
        source_size: (usize, usize),
        rgba: &[u8],
    ) {
        let (x, y, width, height) = destination;
        let (source_width, source_height) = source_size;
        if width == 0
            || height == 0
            || source_width == 0
            || source_height == 0
            || rgba.len() < source_width.saturating_mul(source_height).saturating_mul(4)
        {
            return;
        }

        for dy in 0..height {
            let sy = dy.saturating_mul(source_height) / height;
            for dx in 0..width {
                let sx = dx.saturating_mul(source_width) / width;
                let source_index = sy
                    .saturating_mul(source_width)
                    .saturating_add(sx)
                    .saturating_mul(4);
                let red = u32::from(rgba[source_index]);
                let green = u32::from(rgba[source_index + 1]);
                let blue = u32::from(rgba[source_index + 2]);
                let alpha = f32::from(rgba[source_index + 3]) / 255.0;
                let color = (red << 16) | (green << 8) | blue;
                self.blend_coverage(
                    i32::try_from(x.saturating_add(dx)).unwrap_or(i32::MAX),
                    i32::try_from(y.saturating_add(dy)).unwrap_or(i32::MAX),
                    color,
                    alpha,
                );
            }
        }
    }

    /// A hairline separator. Drawn as a filled rectangle because the canvas
    /// has no per-pixel alpha, so a 1px line is a 1px fill.
    fn h_line(&mut self, x: usize, y: usize, line_width: usize, color: u32) {
        self.fill_rect(x, y, line_width, 1, color);
    }

    fn v_line(&mut self, x: usize, y: usize, line_height: usize, color: u32) {
        if x >= self.width {
            return;
        }
        let max_y = y.saturating_add(line_height).min(self.height);
        for py in y..max_y {
            self.pixels[py * self.width + x] = color;
        }
    }

    /// Rasterize a true filled round rectangle with a one-pixel continuous
    /// outline. The previous three-crossbar approximation left large black
    /// triangular notches on every card corner at Windows DPI scales.
    #[allow(clippy::many_single_char_names, clippy::too_many_arguments)]
    fn rounded_panel(
        &mut self,
        x: usize,
        y: usize,
        w: usize,
        h: usize,
        r: usize,
        bg: u32,
        border: u32,
    ) {
        if w < 2 || h < 2 || x >= self.width || y >= self.height {
            return;
        }
        let radius = r.min(w / 2).min(h / 2);
        if radius < 2 {
            self.fill_rect(x, y, w, h, bg);
            self.stroke_rect(x, y, w, h, 1, border);
            return;
        }
        let inner_radius = radius.saturating_sub(1);
        let outer_center = radius.saturating_sub(1);
        let outer_sq = radius.saturating_mul(radius);
        let inner_sq = inner_radius.saturating_mul(inner_radius);
        let max_x = x.saturating_add(w).min(self.width);
        let max_y = y.saturating_add(h).min(self.height);
        for py in y..max_y {
            let ly = py - y;
            for px in x..max_x {
                let lx = px - x;
                let dx = if lx < radius {
                    outer_center - lx
                } else {
                    lx.saturating_sub(w.saturating_sub(radius))
                };
                let dy = if ly < radius {
                    outer_center - ly
                } else {
                    ly.saturating_sub(h.saturating_sub(radius))
                };
                let corner = (lx < radius || lx >= w - radius) && (ly < radius || ly >= h - radius);
                let outside = corner
                    && (dx.saturating_mul(dx).saturating_add(dy.saturating_mul(dy)) > outer_sq);
                if outside {
                    continue;
                }
                let outline = lx == 0
                    || ly == 0
                    || lx + 1 == w
                    || ly + 1 == h
                    || (corner
                        && dx.saturating_mul(dx).saturating_add(dy.saturating_mul(dy)) >= inner_sq);
                self.pixels[py * self.width + px] = if outline { border } else { bg };
            }
        }
    }

    #[allow(
        clippy::many_single_char_names,
        clippy::too_many_arguments,
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::suboptimal_flops
    )]
    fn rounded_gradient_panel(
        &mut self,
        x: usize,
        y: usize,
        w: usize,
        h: usize,
        top_color: u32,
        bottom_color: u32,
        border: u32,
    ) {
        if w < 2 || h < 2 {
            return;
        }
        let tr = (top_color >> 16) & 0xff;
        let tg = (top_color >> 8) & 0xff;
        let tb = top_color & 0xff;
        let br = (bottom_color >> 16) & 0xff;
        let bg = (bottom_color >> 8) & 0xff;
        let bb = bottom_color & 0xff;

        let radius = 12.min(w / 2).min(h / 2);
        let inner_radius = radius.saturating_sub(1);
        for row in 0..h.min(self.height.saturating_sub(y)) {
            let py = y + row;
            let frac = row as f32 / h.max(1) as f32;
            let cr = (tr as f32 * (1.0 - frac) + br as f32 * frac) as u32;
            let cg = (tg as f32 * (1.0 - frac) + bg as f32 * frac) as u32;
            let cb = (tb as f32 * (1.0 - frac) + bb as f32 * frac) as u32;
            let color = (cr << 16) | (cg << 8) | cb;
            for col in 0..w.min(self.width.saturating_sub(x)) {
                let dx = radius
                    .saturating_sub(1)
                    .saturating_sub(col)
                    .max(col.saturating_sub(w.saturating_sub(radius)));
                let dy = radius
                    .saturating_sub(1)
                    .saturating_sub(row)
                    .max(row.saturating_sub(h.saturating_sub(radius)));
                let distance = dx * dx + dy * dy;
                let corner =
                    (col < radius || col >= w - radius) && (row < radius || row >= h - radius);
                if corner && distance > radius * radius {
                    continue;
                }
                let outline = col == 0
                    || row == 0
                    || col + 1 == w
                    || row + 1 == h
                    || (corner && distance >= inner_radius * inner_radius);
                self.pixels[py * self.width + x + col] = if outline { border } else { color };
            }
        }
    }

    #[allow(
        clippy::too_many_arguments,
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    fn soft_glow(&mut self, cx: usize, cy: usize, rx: usize, ry: usize, color: u32, alpha: f32) {
        if rx == 0 || ry == 0 {
            return;
        }
        let x_min = cx.saturating_sub(rx);
        let x_max = cx.saturating_add(rx).min(self.width);
        let y_min = cy.saturating_sub(ry);
        let y_max = cy.saturating_add(ry).min(self.height);
        for y in y_min..y_max {
            let dy = (y as f32 - cy as f32) / ry as f32;
            for x in x_min..x_max {
                let dx = (x as f32 - cx as f32) / rx as f32;
                let rad2 = dx.mul_add(dx, dy * dy);
                if rad2 < 1.0 {
                    let falloff = (1.0 - rad2).powi(3);
                    self.blend_coverage(
                        i32::try_from(x).unwrap_or(i32::MAX),
                        i32::try_from(y).unwrap_or(i32::MAX),
                        color,
                        falloff * alpha,
                    );
                }
            }
        }
    }

    fn stroke_rect(
        &mut self,
        x: usize,
        y: usize,
        rect_width: usize,
        rect_height: usize,
        thickness: usize,
        color: u32,
    ) {
        self.fill_rect(x, y, rect_width, thickness, color);
        self.fill_rect(
            x,
            y.saturating_add(rect_height.saturating_sub(thickness)),
            rect_width,
            thickness,
            color,
        );
        self.fill_rect(x, y, thickness, rect_height, color);
        self.fill_rect(
            x.saturating_add(rect_width.saturating_sub(thickness)),
            y,
            thickness,
            rect_height,
            color,
        );
    }

    // Glyph advances are finite, screen-bounded float values; usize only
    // records the conservative rounded pixel extent for clipping.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    fn text_width(text: &str, scale: usize) -> usize {
        if let Some(font) = native_ui_font_for_scale(scale) {
            let scaled = font.as_scaled(PxScale::from(native_text_size(scale)));
            let sum: f32 = text
                .chars()
                .map(|c| scaled.h_advance(scaled.glyph_id(c)))
                .sum();
            return sum.ceil() as usize;
        }
        text.chars().count().saturating_mul(9).saturating_mul(scale)
    }

    /// Clip text to its real font advances rather than dividing by a fixed
    /// bitmap-cell width. Reserve ellipsis width to protect neighboring cards.
    fn text_clipped(
        &mut self,
        x: usize,
        y: usize,
        text: &str,
        scale: usize,
        max_width: usize,
        color: u32,
    ) {
        if max_width == 0 {
            return;
        }
        if Self::text_width(text, scale) <= max_width {
            self.text(x, y, text, scale, color);
            return;
        }
        let ellipsis = "...";
        let dots_width = Self::text_width(ellipsis, scale);
        if dots_width >= max_width {
            return;
        }
        let mut kept = String::new();
        for c in text.chars() {
            kept.push(c);
            if Self::text_width(&kept, scale).saturating_add(dots_width) > max_width {
                kept.pop();
                break;
            }
        }
        let used_width = Self::text_width(&kept, scale);
        self.text(x, y, &kept, scale, color);
        self.text(x.saturating_add(used_width), y, ellipsis, scale, color);
    }

    fn text_centered(
        &mut self,
        x: usize,
        y: usize,
        width: usize,
        text: &str,
        scale: usize,
        color: u32,
    ) {
        let measured = Self::text_width(text, scale);
        let inset = width.saturating_sub(measured) / 2;
        self.text_clipped(
            x + inset,
            y,
            text,
            scale,
            width.saturating_sub(inset),
            color,
        );
    }

    fn text_right(&mut self, right_edge: usize, y: usize, text: &str, scale: usize, color: u32) {
        let width = Self::text_width(text, scale);
        self.text(right_edge.saturating_sub(width), y, text, scale, color);
    }

    // The alpha fraction is clamped to [0,1] before converting to the
    // exact 8-bit channel range used for deterministic pixel compositing.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    fn blend_coverage(&mut self, x: i32, y: i32, color: u32, coverage: f32) {
        let (Ok(x), Ok(y)) = (usize::try_from(x), usize::try_from(y)) else {
            return;
        };
        if x >= self.width || y >= self.height {
            return;
        }
        let alpha = (coverage.clamp(0.0, 1.0) * 255.0).round() as u32;
        if alpha == 0 {
            return;
        }
        let background = self.pixels[y * self.width + x];
        let inverse = 255 - alpha;
        let mut blended = 0_u32;
        for shift in [0_u32, 8, 16] {
            let foreground = (color >> shift) & 0xff;
            let behind = (background >> shift) & 0xff;
            let mix = (foreground * alpha + behind * inverse + 127) / 255;
            blended |= mix << shift;
        }
        self.pixels[y * self.width + x] = blended;
    }

    // Font APIs use f32 coordinates and signed raster bounds. The viewport
    // clips all pixel writes, and the glyph API bounds each local delta.
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap
    )]
    fn text(&mut self, x: usize, y: usize, text: &str, scale: usize, color: u32) {
        if let Some(font) = native_ui_font_for_scale(scale) {
            let px = PxScale::from(native_text_size(scale));
            let scaled = font.as_scaled(px);
            let mut cursor_x = x as f32;
            let baseline = y as f32 + scaled.ascent();
            for character in text.chars() {
                let id = scaled.glyph_id(character);
                let glyph = id.with_scale_and_position(px, point(cursor_x, baseline));
                if let Some(outline) = font.outline_glyph(glyph) {
                    let bounds = outline.px_bounds();
                    let left = bounds.min.x as i32;
                    let top = bounds.min.y as i32;
                    outline.draw(|dx, dy, coverage| {
                        self.blend_coverage(
                            left.saturating_add(dx as i32),
                            top.saturating_add(dy as i32),
                            color,
                            coverage,
                        );
                    });
                }
                cursor_x += scaled.h_advance(id);
            }
            return;
        }
        let mut cursor_x = x;
        for character in text.chars() {
            if let Some(glyph) = BASIC_FONTS.get(character) {
                for (row, bits) in glyph.iter().enumerate() {
                    for column in 0..8 {
                        if bits & (1 << column) != 0 {
                            self.fill_rect(
                                cursor_x + column * scale,
                                y + row * scale,
                                scale,
                                scale,
                                color,
                            );
                        }
                    }
                }
            }
            cursor_x = cursor_x.saturating_add(9 * scale);
        }
    }

    /// A filled status dot: online devices get accent, offline get muted.
    fn dot(&mut self, cx: usize, cy: usize, radius: usize, color: u32) {
        let diameter = radius.saturating_mul(2);
        // The offset from the centre is taken with `abs_diff`, so no cast to a
        // signed type is needed and the subtraction cannot wrap. Comparing
        // squared distances keeps the loop in `usize` throughout.
        let radius_sq = radius.saturating_mul(radius);
        for dy in 0..diameter {
            for dx in 0..diameter {
                let ox = dx.abs_diff(radius);
                let oy = dy.abs_diff(radius);
                if ox.saturating_mul(ox).saturating_add(oy.saturating_mul(oy)) <= radius_sq {
                    self.fill_rect(
                        cx.saturating_sub(radius).saturating_add(dx),
                        cy.saturating_sub(radius).saturating_add(dy),
                        1,
                        1,
                        color,
                    );
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
struct Palette {
    background: u32,
    surface: u32,
    foreground: u32,
    accent: u32,
    danger: u32,
    muted: u32,
    border: u32,
}

const fn palette_for(visual: crate::VisualSystem) -> Palette {
    Palette {
        background: packed_rgb(visual.background_rgb),
        surface: packed_rgb(visual.surface_rgb),
        foreground: packed_rgb(visual.foreground_rgb),
        accent: packed_rgb(visual.accent_rgb),
        danger: packed_rgb(visual.danger_rgb),
        muted: packed_rgb(visual.muted_rgb),
        border: packed_rgb(visual.border_rgb),
    }
}

fn draw_top_bar(
    canvas: &mut Canvas<'_>,
    presentation: &PresentationModel,
    layout: &ShellLayout,
    palette: Palette,
) {
    let bar = layout.top_bar_height;

    // Title on the left, status pill on the right. The red is spent here on
    // the status dot only -- enough to read the shell's state at a glance
    // without tinting the chrome.
    // At compact widths a 2x title intersects the status pill. Use a
    // measured one-line title and clip the secondary label to the viewport.
    // The narrow shell keeps the same single official brand mark as the
    // wide dashboard; it never draws a second mark in content cards.
    if let Some(mark) = official_kmj_mark() {
        canvas.image_rgba(
            (layout.content_x, 13, 38, 38),
            (
                usize::try_from(mark.width).unwrap_or(0),
                usize::try_from(mark.height).unwrap_or(0),
            ),
            &mark.rgba,
        );
    }
    let title_x = layout.content_x.saturating_add(47);
    let title_scale = if canvas.width < 480 { 1 } else { 2 };
    let title = if canvas.width < 480 {
        "OmniDesk"
    } else {
        presentation.title
    };
    canvas.text(
        title_x,
        (bar / 2).saturating_sub(9),
        title,
        title_scale,
        palette.foreground,
    );
    canvas.text_clipped(
        title_x,
        (bar / 2).saturating_add(13),
        "KMJ TECHNO",
        1,
        canvas
            .width
            .saturating_sub(title_x.saturating_add(layout.gutter)),
        palette.muted,
    );

    let status_width = Canvas::text_width(presentation.status, 1);
    let pill_right = layout
        .content_x
        .saturating_add(layout.content_width)
        .saturating_add(if layout.shows_panel() {
            layout.gutter + layout.panel_width
        } else {
            0
        });
    let pill_x = pill_right.saturating_sub(status_width + 22);
    canvas.fill_rect(
        pill_x,
        (bar / 2).saturating_sub(11),
        status_width + 22,
        22,
        palette.surface,
    );
    canvas.stroke_rect(
        pill_x,
        (bar / 2).saturating_sub(11),
        status_width + 22,
        22,
        1,
        palette.border,
    );
    canvas.dot(pill_x + 11, bar / 2, 3, palette.accent);
    canvas.text(
        pill_x + 20,
        (bar / 2).saturating_sub(4),
        presentation.status,
        1,
        palette.foreground,
    );

    canvas.h_line(0, bar.saturating_sub(1), canvas.width, palette.border);
}

fn draw_content_header(
    canvas: &mut Canvas<'_>,
    presentation: &PresentationModel,
    layout: &ShellLayout,
    palette: Palette,
) {
    let y = layout.top_bar_height + layout.gutter;
    canvas.text(
        layout.content_x,
        y,
        presentation.panel_title,
        2,
        palette.foreground,
    );
    canvas.text(
        layout.content_x,
        y.saturating_add(28),
        &presentation.summary,
        1,
        palette.muted,
    );
}

fn draw_quick_connect(
    canvas: &mut Canvas<'_>,
    presentation: &PresentationModel,
    layout: &ShellLayout,
    palette: Palette,
) {
    let x = layout.content_x;
    let y = layout.top_bar_height + 76;
    let width = layout.content_width;
    let height = 138;

    canvas.fill_rect(x, y, width, height, palette.surface);
    canvas.stroke_rect(x, y, width, height, 1, palette.border);
    canvas.fill_rect(x, y, 3, height, palette.accent);

    let inner_x = x + 22;
    let inner_y = y + 18;
    canvas.text(inner_x, inner_y, "YOUR OMNIDESK ID", 1, palette.muted);
    canvas.text(inner_x, inner_y + 24, "NOT ASSIGNED", 2, palette.foreground);
    let split_x = x + width / 2;
    let identity_width = if width >= 560 {
        split_x.saturating_sub(inner_x + 12)
    } else {
        width.saturating_sub(44)
    };
    canvas.text_clipped(
        inner_x,
        inner_y + 54,
        "Identity appears only after secure device registration.",
        1,
        identity_width,
        palette.muted,
    );

    if width >= 560 {
        canvas.fill_rect(split_x, y + 18, 1, height - 36, palette.border);
        let remote_x = split_x + 22;
        let remote_width = x + width - remote_x - 22;

        canvas.text(remote_x, inner_y, "REMOTE DEVICE ID", 1, palette.muted);
        canvas.fill_rect(remote_x, inner_y + 24, remote_width, 34, palette.background);
        canvas.stroke_rect(remote_x, inner_y + 24, remote_width, 34, 1, palette.border);
        canvas.text_clipped(
            remote_x + 12,
            inner_y + 36,
            "SELECT A REGISTERED DEVICE BELOW",
            1,
            remote_width.saturating_sub(24),
            palette.muted,
        );

        let button_width = remote_width.min(156);
        canvas.fill_rect(
            remote_x,
            inner_y + 72,
            button_width,
            30,
            if presentation.controls.iter().any(|control| control.enabled) {
                palette.accent
            } else {
                palette.border
            },
        );
        canvas.text(
            remote_x + 16,
            inner_y + 83,
            "CONNECT",
            1,
            palette.foreground,
        );
        let message_x = remote_x + button_width + 12;
        canvas.text_clipped(
            message_x,
            inner_y + 83,
            "Use an online device",
            1,
            x.saturating_add(width).saturating_sub(message_x + 12),
            palette.muted,
        );
    } else {
        canvas.text_clipped(
            inner_x,
            inner_y + 82,
            "REMOTE DEVICE: SELECT AN ONLINE DEVICE BELOW",
            1,
            width.saturating_sub(44),
            palette.muted,
        );
    }
}

/// Whether an action destroys something the user would have to re-establish.
///
/// Denying a request and ending a live session are both destructive, and
/// marking them is the one place the second red earns its keep: a user
/// confirming "Deny" should not have to read it to know it ends something.
const fn is_destructive(action: crate::DesktopAction) -> bool {
    matches!(
        action,
        crate::DesktopAction::DenyPermission | crate::DesktopAction::Disconnect
    )
}

fn draw_controls(
    canvas: &mut Canvas<'_>,
    presentation: &PresentationModel,
    layout: &ShellLayout,
    palette: Palette,
) {
    let rects = control_rects_for(presentation, canvas.width, canvas.height);
    let visible = layout.visible_rows();

    for (control, rect) in presentation.controls.iter().zip(rects).take(visible) {
        let is_online = control.enabled;
        let destructive = is_destructive(control.action);
        canvas.fill_rect(rect.x, rect.y, rect.width, rect.height, palette.surface);

        // A red left edge on every enabled row brought back the "everything
        // is red" problem, so the enabled cue is a dot and the border is the
        // neutral hairline -- except on a destructive action, which gets the
        // red edge because that is the one thing the colour must warn about.
        canvas.fill_rect(
            rect.x,
            rect.y,
            1,
            rect.height,
            if destructive {
                palette.danger
            } else {
                palette.border
            },
        );
        canvas.dot(
            rect.x + 22,
            rect.y + rect.height / 2,
            4,
            if is_online {
                palette.accent
            } else {
                palette.muted
            },
        );

        // Reserve enough space for the actual trailing status string before
        // rendering the device label. A fixed 96px inset was insufficient for
        // "UNAVAILABLE", which collided with the label on narrow windows.
        let trailing = if is_online {
            format!("[{}]", control.keyboard_key.to_ascii_uppercase())
        } else if matches!(control.action, crate::DesktopAction::ConnectDevice(_, _)) {
            "OFFLINE".to_owned()
        } else {
            "UNAVAILABLE".to_owned()
        };
        let label_color = if is_online {
            palette.foreground
        } else {
            palette.muted
        };
        let trailing_width = Canvas::text_width(&trailing, 1);
        canvas.text_clipped(
            rect.x + 40,
            rect.y + 12,
            &control.label,
            1,
            rect.width.saturating_sub(40 + trailing_width + 24),
            label_color,
        );
        canvas.text_right(
            rect.x + rect.width - 14,
            rect.y + 12,
            &trailing,
            1,
            palette.muted,
        );
        canvas.h_line(
            rect.x + 1,
            rect.y + rect.height.saturating_sub(1),
            rect.width.saturating_sub(2),
            palette.border,
        );
    }

    if presentation.controls.is_empty() {
        // An empty list drawn as nothing at all reads as a failed render. The
        // empty state says what is missing and what would fill it, so a
        // viewer can tell the difference between "no devices yet" and "the
        // app is broken".
        let empty_y = layout.first_row_y().saturating_add(8);
        canvas.text(
            layout.content_x,
            empty_y,
            "NO DEVICES REGISTERED",
            1,
            palette.muted,
        );
        canvas.text(
            layout.content_x,
            empty_y.saturating_add(24),
            "A device appears here once it has paired with this account.",
            1,
            palette.muted,
        );
    }
}

fn draw_panel(
    canvas: &mut Canvas<'_>,
    presentation: &PresentationModel,
    layout: &ShellLayout,
    palette: Palette,
) {
    if !layout.shows_panel() {
        return;
    }

    let panel_y = layout.top_bar_height + layout.gutter;
    let panel_height = layout.content_height.saturating_sub(layout.gutter * 2);

    canvas.fill_rect(
        layout.panel_x,
        panel_y,
        layout.panel_width,
        panel_height,
        palette.surface,
    );
    canvas.stroke_rect(
        layout.panel_x,
        panel_y,
        layout.panel_width,
        panel_height,
        1,
        palette.border,
    );

    let inner_x = layout.panel_x + 18;
    let inner_width = layout.panel_width.saturating_sub(36);

    canvas.text(inner_x, panel_y + 18, "DETAILS", 1, palette.muted);
    canvas.h_line(inner_x, panel_y + 36, inner_width, palette.border);

    let mut row_y = panel_y + 52;
    for detail in &presentation.details {
        canvas.text_clipped(inner_x, row_y, detail, 1, inner_width, palette.foreground);
        row_y = row_y.saturating_add(26);
    }
}

fn draw_footer(
    canvas: &mut Canvas<'_>,
    presentation: &PresentationModel,
    layout: &ShellLayout,
    palette: Palette,
) {
    let y = canvas.height.saturating_sub(layout.footer_height);
    canvas.h_line(0, y, canvas.width, palette.border);

    // Footer shortcuts must never collide with right-aligned status text.
    let shortcut_text = if canvas.width < 540 {
        "TAB / ENTER / ESC"
    } else {
        "TAB CYCLE   ENTER SELECT   ESC BACK"
    };
    let status_width = Canvas::text_width(presentation.status, 1);
    canvas.text_clipped(
        layout.content_x,
        y + 16,
        shortcut_text,
        1,
        layout.content_width.saturating_sub(status_width + 28),
        palette.muted,
    );
    canvas.text_right(
        layout.content_x + layout.content_width,
        y + 16,
        presentation.status,
        1,
        palette.muted,
    );
}

// Real, product-derived four-column canvas for the exact owner-locked
// 1419x611 desktop application reference. No demo wallpaper, manufactured
// devices, or fabricated connection metrics may be rendered here.
const VERIFIED_GREEN: u32 = 0x1f_da_78;

fn locked_frame(
    canvas: &mut Canvas<'_>,
    left: usize,
    top: usize,
    width: usize,
    height: usize,
    palette: Palette,
) {
    canvas.fill_rect(left, top, width, height, palette.surface);
    canvas.stroke_rect(left, top, width, height, 1, palette.border);
}

fn locked_label(
    canvas: &mut Canvas<'_>,
    x: usize,
    y: usize,
    width: usize,
    label: &str,
    color: u32,
) {
    canvas.text_clipped(x, y, label, 1, width, color);
}

fn draw_locked_header(
    canvas: &mut Canvas<'_>,
    presentation: &PresentationModel,
    layout: &LockedDashboardLayout,
    p: Palette,
) {
    // Header: branding, search affordance and account utilities, as in lock.
    canvas.fill_rect(0, 0, canvas.width, layout.top_bar_height, p.surface);
    canvas.fill_rect(0, 0, canvas.width, 2, p.accent);
    canvas.h_line(0, layout.top_bar_height - 1, canvas.width, p.border);
    if let Some(mark) = official_kmj_mark() {
        canvas.image_rgba(
            (14, 12, 44, 44),
            (
                usize::try_from(mark.width).unwrap_or(0),
                usize::try_from(mark.height).unwrap_or(0),
            ),
            &mark.rgba,
        );
    }
    // One approved KMJ mark and one company wordmark per window. OmniDesk
    // is the product label, not an additional copy of the brand logo.
    canvas.text(70, 19, "KMJ TECHNO", 2, p.foreground);
    canvas.text(70, 45, "INNOVATE | BUILD | SCALE", 1, p.muted);
    locked_label(canvas, 295, 20, 155, "OmniDesk", p.foreground);
    locked_label(canvas, 295, 44, 155, "Remote Access", p.muted);

    let search_x = canvas.width / 3;
    let search_w = canvas.width / 3;
    canvas.fill_rect(search_x, 15, search_w, 37, p.background);
    canvas.stroke_rect(search_x, 15, search_w, 37, 1, p.border);
    locked_label(
        canvas,
        search_x + 14,
        29,
        search_w.saturating_sub(28),
        "SEARCH UNAVAILABLE UNTIL DEVICE SYNC",
        p.muted,
    );

    let settings_rect = layout.settings_button_rect(canvas.width);
    let help_rect = layout.help_button_rect(canvas.width);
    let settings_color = if presentation.nav_tab == omnidesk_core::product_shell::NavTab::Settings {
        p.accent
    } else {
        p.muted
    };
    let help_color = if presentation.help_open {
        p.accent
    } else {
        p.muted
    };
    locked_label(
        canvas,
        settings_rect.x,
        29,
        settings_rect.width,
        "SETTINGS",
        settings_color,
    );
    locked_label(canvas, help_rect.x, 29, help_rect.width, "HELP", help_color);
}

fn draw_locked_nav_icon(canvas: &mut Canvas<'_>, index: usize, x: usize, y: usize, color: u32) {
    // Low-overdraw monochrome vector-style icons; no external font/icon
    // dependency or fabricated online/connection state.
    match index {
        0 => {
            canvas.stroke_rect(x, y, 16, 12, 1, color);
            canvas.fill_rect(x + 7, y + 12, 2, 3, color);
            canvas.fill_rect(x + 4, y + 15, 8, 1, color);
        }
        1 => {
            canvas.stroke_rect(x, y + 4, 10, 8, 1, color);
            canvas.stroke_rect(x + 7, y, 10, 8, 1, color);
        }
        2 => {
            canvas.stroke_rect(x + 2, y, 12, 16, 1, color);
            canvas.fill_rect(x + 5, y + 6, 6, 1, color);
        }
        3 => {
            for dy in [0, 8] {
                for dx in [0, 8] {
                    canvas.stroke_rect(x + dx, y + dy, 6, 6, 1, color);
                }
            }
        }
        4 => {
            canvas.stroke_rect(x + 2, y + 2, 12, 12, 1, color);
            canvas.dot(x + 8, y + 8, 3, color);
        }
        5 => {
            canvas.stroke_rect(x + 3, y, 10, 13, 1, color);
            canvas.fill_rect(x + 7, y + 8, 2, 5, color);
        }
        _ => {
            canvas.dot(x + 8, y + 8, 7, color);
            canvas.dot(x + 8, y + 8, 3, 0x0e_11_14);
        }
    }
}

fn draw_locked_navigation(
    canvas: &mut Canvas<'_>,
    presentation: &PresentationModel,
    layout: &LockedDashboardLayout,
    p: Palette,
) {
    let nav = layout.navigation;
    let nav_labels = [
        "Devices",
        "Connections",
        "File Transfer",
        "Remote Actions",
        "Automation",
        "Security",
        "Settings",
    ];
    let nav_tabs = [
        omnidesk_core::product_shell::NavTab::Devices,
        omnidesk_core::product_shell::NavTab::Connections,
        omnidesk_core::product_shell::NavTab::FileTransfer,
        omnidesk_core::product_shell::NavTab::RemoteActions,
        omnidesk_core::product_shell::NavTab::Automation,
        omnidesk_core::product_shell::NavTab::Security,
        omnidesk_core::product_shell::NavTab::Settings,
    ];
    for (index, label) in nav_labels.iter().enumerate() {
        let rect = layout.nav_tab_rect(index);
        let active = nav_tabs[index] == presentation.nav_tab;
        if active {
            // The premium lock uses a red selection marker, not a glowing
            // destructive-looking border around every selected nav row.
            canvas.fill_rect(rect.x, rect.y, rect.width, rect.height, 0x52_13_27);
            canvas.stroke_rect(rect.x, rect.y, rect.width, rect.height, 1, p.border);
            canvas.fill_rect(rect.x, rect.y, 3, rect.height, p.accent);
        }
        let item_color = if active { p.foreground } else { p.muted };
        draw_locked_nav_icon(canvas, index, rect.x + 7, rect.y + 10, item_color);
        locked_label(
            canvas,
            rect.x + 29,
            rect.y + 13,
            rect.width.saturating_sub(34),
            label,
            item_color,
        );
    }
    let nav_bottom = nav.y + nav.height;
    canvas.fill_rect(nav.x + 9, nav_bottom - 69, nav.width - 18, 56, p.background);
    canvas.stroke_rect(nav.x + 9, nav_bottom - 69, nav.width - 18, 56, 1, p.border);
    canvas.dot(nav.x + 22, nav_bottom - 47, 4, p.muted);
    locked_label(
        canvas,
        nav.x + 32,
        nav_bottom - 51,
        nav.width.saturating_sub(48),
        "Disconnected",
        p.foreground,
    );
    locked_label(
        canvas,
        nav.x + 17,
        nav_bottom - 28,
        nav.width.saturating_sub(28),
        "Local device",
        p.muted,
    );
}

fn draw_locked_device_rows(
    canvas: &mut Canvas<'_>,
    presentation: &PresentationModel,
    layout: &LockedDashboardLayout,
    p: Palette,
) {
    let devices = layout.devices;
    let all_color = if presentation.device_filter == omnidesk_core::product_shell::DeviceFilter::All
    {
        p.foreground
    } else {
        p.muted
    };
    let online_color =
        if presentation.device_filter == omnidesk_core::product_shell::DeviceFilter::Online {
            p.foreground
        } else {
            p.muted
        };
    let offline_color =
        if presentation.device_filter == omnidesk_core::product_shell::DeviceFilter::Offline {
            p.foreground
        } else {
            p.muted
        };

    locked_label(canvas, devices.x + 15, devices.y + 75, 45, "ALL", all_color);
    locked_label(
        canvas,
        devices.x + 68,
        devices.y + 75,
        65,
        "ONLINE",
        online_color,
    );
    locked_label(
        canvas,
        devices.x + 140,
        devices.y + 75,
        70,
        "OFFLINE",
        offline_color,
    );

    let empty_directory = presentation.controls.len() == 1
        && matches!(
            presentation.controls[0].action,
            crate::DesktopAction::FocusDevices
        )
        && !presentation.controls[0].enabled;
    if empty_directory {
        locked_label(
            canvas,
            devices.x + 14,
            devices.y + 112,
            devices.width - 28,
            "No online device available",
            p.muted,
        );
        locked_label(
            canvas,
            devices.x + 14,
            devices.y + 136,
            devices.width - 28,
            "Pair a trusted device first",
            p.muted,
        );
    }
    if presentation.primary_view == omnidesk_core::product_shell::PrimaryView::Devices {
        for (index, control) in presentation.controls.iter().enumerate() {
            if matches!(control.action, crate::DesktopAction::FocusDevices) && !control.enabled {
                continue;
            }
            let rect = layout.device_row(index);
            if rect.y + rect.height >= devices.y + devices.height - 12 {
                break;
            }
            canvas.fill_rect(rect.x, rect.y, rect.width, rect.height, p.background);
            canvas.stroke_rect(rect.x, rect.y, rect.width, rect.height, 1, p.border);
            canvas.dot(
                rect.x + 14,
                rect.y + rect.height / 2,
                4,
                if control.enabled {
                    VERIFIED_GREEN
                } else {
                    p.muted
                },
            );
            locked_label(
                canvas,
                rect.x + 28,
                rect.y + 18,
                rect.width.saturating_sub(44),
                &control.label,
                if control.enabled {
                    p.foreground
                } else {
                    p.muted
                },
            );
        }
    }
}

fn draw_locked_secondary_tab(
    canvas: &mut Canvas<'_>,
    nav_tab: omnidesk_core::product_shell::NavTab,
    devices_x: usize,
    devices_y: usize,
    devices_width: usize,
    p: Palette,
) {
    let (line1, line2) = match nav_tab {
        omnidesk_core::product_shell::NavTab::Connections => (
            "No active connections",
            "Pair or connect a peer to view active sessions",
        ),
        omnidesk_core::product_shell::NavTab::FileTransfer => (
            "No active transfer session",
            "Connect to a device to send or receive files",
        ),
        omnidesk_core::product_shell::NavTab::RemoteActions => (
            "Select a device",
            "Remote actions require an active connection",
        ),
        omnidesk_core::product_shell::NavTab::Automation => (
            "No scheduled tasks",
            "Automations run on paired host devices",
        ),
        omnidesk_core::product_shell::NavTab::Security => {
            ("Security status", "Transport security not verified")
        }
        omnidesk_core::product_shell::NavTab::Settings => {
            ("Settings view", "Default display quality: Balanced")
        }
        omnidesk_core::product_shell::NavTab::Devices => ("Unavailable", "No data"),
    };
    locked_label(
        canvas,
        devices_x + 14,
        devices_y + 80,
        devices_width - 28,
        line1,
        p.foreground,
    );
    locked_label(
        canvas,
        devices_x + 14,
        devices_y + 105,
        devices_width - 28,
        line2,
        p.muted,
    );
}

fn draw_locked_devices(
    canvas: &mut Canvas<'_>,
    presentation: &PresentationModel,
    layout: &LockedDashboardLayout,
    p: Palette,
) {
    let devices = layout.devices;
    let nav_tab = presentation.nav_tab;
    let col_title = match nav_tab {
        omnidesk_core::product_shell::NavTab::Devices => "Devices",
        omnidesk_core::product_shell::NavTab::Connections => "Connections",
        omnidesk_core::product_shell::NavTab::FileTransfer => "File Transfer",
        omnidesk_core::product_shell::NavTab::RemoteActions => "Remote Actions",
        omnidesk_core::product_shell::NavTab::Automation => "Automation",
        omnidesk_core::product_shell::NavTab::Security => "Security",
        omnidesk_core::product_shell::NavTab::Settings => "Settings",
    };

    locked_label(
        canvas,
        devices.x + 14,
        devices.y + 21,
        devices.width - 28,
        col_title,
        p.foreground,
    );
    canvas.fill_rect(
        devices.x + 10,
        devices.y + 60,
        devices.width - 20,
        1,
        p.border,
    );

    if nav_tab == omnidesk_core::product_shell::NavTab::Devices {
        draw_locked_device_rows(canvas, presentation, layout, p);
    } else {
        draw_locked_secondary_tab(canvas, nav_tab, devices.x, devices.y, devices.width, p);
    }
}

fn draw_locked_your_id_card(
    canvas: &mut Canvas<'_>,
    presentation: &PresentationModel,
    layout: &LockedDashboardLayout,
    p: Palette,
) {
    let your_id_card = layout.your_id_card_rect();
    canvas.fill_rect(
        your_id_card.x,
        your_id_card.y,
        your_id_card.width,
        your_id_card.height,
        p.surface,
    );
    canvas.stroke_rect(
        your_id_card.x,
        your_id_card.y,
        your_id_card.width,
        your_id_card.height,
        1,
        p.border,
    );
    locked_label(
        canvas,
        your_id_card.x + 16,
        your_id_card.y + 14,
        your_id_card.width.saturating_sub(32),
        "THIS DESKTOP  ·  YOUR ID",
        p.muted,
    );

    let id_str = if presentation.local_device_id.is_empty() {
        "NOT INITIALIZED"
    } else {
        &presentation.local_device_id
    };
    locked_label(
        canvas,
        your_id_card.x + 16,
        your_id_card.y + 50,
        your_id_card.width.saturating_sub(140),
        id_str,
        p.foreground,
    );

    let copy_btn = layout.your_id_copy_btn_rect();
    canvas.fill_rect(
        copy_btn.x,
        copy_btn.y,
        copy_btn.width,
        copy_btn.height,
        p.border,
    );
    canvas.stroke_rect(
        copy_btn.x,
        copy_btn.y,
        copy_btn.width,
        copy_btn.height,
        1,
        p.muted,
    );
    locked_label(
        canvas,
        copy_btn.x + 14,
        copy_btn.y + 10,
        copy_btn.width.saturating_sub(28),
        "COPY ID",
        p.foreground,
    );
}

fn draw_locked_remote_id_input(
    canvas: &mut Canvas<'_>,
    presentation: &PresentationModel,
    input_rect: crate::layout::DashboardRect,
    p: Palette,
) {
    canvas.fill_rect(
        input_rect.x,
        input_rect.y,
        input_rect.width,
        input_rect.height,
        p.background,
    );
    let input_border_color = if presentation.remote_id_focused {
        p.accent
    } else {
        p.border
    };
    canvas.stroke_rect(
        input_rect.x,
        input_rect.y,
        input_rect.width,
        input_rect.height,
        if presentation.remote_id_focused { 2 } else { 1 },
        input_border_color,
    );

    if presentation.remote_id_input.is_empty() {
        if presentation.remote_id_focused {
            locked_label(
                canvas,
                input_rect.x + 12,
                input_rect.y + 11,
                input_rect.width.saturating_sub(24),
                "|",
                p.accent,
            );
        } else {
            locked_label(
                canvas,
                input_rect.x + 12,
                input_rect.y + 11,
                input_rect.width.saturating_sub(24),
                "e.g. 123-456-789",
                p.muted,
            );
        }
    } else {
        let display_text = if presentation.remote_id_focused {
            format!("{}|", presentation.remote_id_input)
        } else {
            presentation.remote_id_input.clone()
        };
        locked_label(
            canvas,
            input_rect.x + 12,
            input_rect.y + 11,
            input_rect.width.saturating_sub(24),
            &display_text,
            p.foreground,
        );
    }
}

fn draw_locked_remote_id_card(
    canvas: &mut Canvas<'_>,
    presentation: &PresentationModel,
    layout: &LockedDashboardLayout,
    p: Palette,
) {
    let remote_id_card = layout.remote_id_card_rect();
    canvas.fill_rect(
        remote_id_card.x,
        remote_id_card.y,
        remote_id_card.width,
        remote_id_card.height,
        p.surface,
    );
    canvas.stroke_rect(
        remote_id_card.x,
        remote_id_card.y,
        remote_id_card.width,
        remote_id_card.height,
        1,
        p.border,
    );
    locked_label(
        canvas,
        remote_id_card.x + 16,
        remote_id_card.y + 14,
        remote_id_card.width.saturating_sub(32),
        "CONNECT TO REMOTE DEVICE",
        p.muted,
    );

    draw_locked_remote_id_input(canvas, presentation, layout.remote_id_input_rect(), p);

    let connect_btn = layout.remote_id_connect_btn_rect();
    let connect_enabled = !presentation.remote_id_input.is_empty();
    canvas.fill_rect(
        connect_btn.x,
        connect_btn.y,
        connect_btn.width,
        connect_btn.height,
        if connect_enabled { p.accent } else { p.border },
    );
    canvas.stroke_rect(
        connect_btn.x,
        connect_btn.y,
        connect_btn.width,
        connect_btn.height,
        1,
        if connect_enabled { p.accent } else { p.border },
    );
    locked_label(
        canvas,
        connect_btn.x + 18,
        connect_btn.y + 11,
        connect_btn.width.saturating_sub(36),
        "CONNECT",
        if connect_enabled {
            p.foreground
        } else {
            p.muted
        },
    );
}

fn draw_locked_dual_role_cards(
    canvas: &mut Canvas<'_>,
    presentation: &PresentationModel,
    layout: &LockedDashboardLayout,
    p: Palette,
) {
    draw_locked_your_id_card(canvas, presentation, layout, p);
    draw_locked_remote_id_card(canvas, presentation, layout, p);

    let screen = layout.remote_screen;
    locked_label(
        canvas,
        screen.x + 22,
        screen.y + 248,
        screen.width.saturating_sub(44),
        "Remote access requires verified peer identity and explicit permission",
        p.muted,
    );
}

fn draw_locked_remote_view(
    canvas: &mut Canvas<'_>,
    presentation: &PresentationModel,
    layout: &LockedDashboardLayout,
    p: Palette,
) {
    let viewer = layout.viewer;
    // Remote canvas. A legitimate remote video frame must come from the
    // authenticated frame decoder, never from a screenshot of the reference.
    locked_label(
        canvas,
        viewer.x + 13,
        viewer.y + 22,
        viewer.width - 26,
        presentation.panel_title,
        p.foreground,
    );
    locked_label(
        canvas,
        viewer.x + 13,
        viewer.y + 43,
        viewer.width - 26,
        presentation.status,
        p.muted,
    );
    let screen = layout.remote_screen;
    canvas.fill_rect(
        screen.x,
        screen.y,
        screen.width,
        screen.height,
        p.background,
    );
    canvas.stroke_rect(screen.x, screen.y, screen.width, screen.height, 1, p.border);
    canvas.fill_rect(screen.x + 1, screen.y + 1, screen.width - 2, 3, p.border);

    if presentation.help_open {
        locked_label(
            canvas,
            screen.x + 22,
            screen.y + 22,
            screen.width - 44,
            "KMJ OmniDesk Help & Shortcuts",
            p.foreground,
        );
        locked_label(
            canvas,
            screen.x + 22,
            screen.y + 48,
            screen.width - 44,
            "Navigation: [D] Devices, [C] Connections, [F] File Transfer",
            p.muted,
        );
        locked_label(
            canvas,
            screen.x + 22,
            screen.y + 73,
            screen.width - 44,
            "Management: [M] Automation, [S] Security, [O] Settings",
            p.muted,
        );
        locked_label(
            canvas,
            screen.x + 22,
            screen.y + 98,
            screen.width - 44,
            "Session: [1] Data Saver, [2] Balanced, [3] High, [X] Disconnect",
            p.muted,
        );
        locked_label(
            canvas,
            screen.x + 22,
            screen.y + 123,
            screen.width - 44,
            "Click HELP again to close",
            p.accent,
        );
    } else {
        draw_locked_dual_role_cards(canvas, presentation, layout, p);
    }
}

fn draw_locked_session_tiles(
    canvas: &mut Canvas<'_>,
    presentation: &PresentationModel,
    layout: &LockedDashboardLayout,
    p: Palette,
) {
    let screen = layout.remote_screen;
    // Keyboard/device controls only become clickable in their real shell state.
    let toolbar = layout.session_toolbar;
    let offline_labels = [
        "Send Keys",
        "Clipboard",
        "File Transfer",
        "Remote Shell",
        "Screenshot",
        "More",
    ];
    let active_session =
        presentation.primary_view == omnidesk_core::product_shell::PrimaryView::Session;
    let prompt =
        presentation.primary_view == omnidesk_core::product_shell::PrimaryView::PermissionPrompt;
    if prompt {
        locked_label(
            canvas,
            screen.x + 22,
            screen.y + 107,
            screen.width - 44,
            "APPROVE LOCAL PERMISSION?",
            p.foreground,
        );
        for (index, control) in presentation.controls.iter().enumerate() {
            let rect = layout.permission_button(index);
            canvas.fill_rect(
                rect.x,
                rect.y,
                rect.width,
                rect.height,
                if index == 0 { p.accent } else { p.border },
            );
            locked_label(
                canvas,
                rect.x + 12,
                rect.y + 19,
                rect.width - 24,
                &control.label,
                p.foreground,
            );
        }
    }
    if active_session {
        for (index, control) in presentation.controls.iter().enumerate() {
            let rect = layout.session_button(index, presentation.controls.len());
            canvas.fill_rect(rect.x, rect.y, rect.width, rect.height, p.border);
            canvas.stroke_rect(rect.x, rect.y, rect.width, rect.height, 1, p.muted);
            locked_label(
                canvas,
                rect.x + 6,
                rect.y + 18,
                rect.width.saturating_sub(12),
                &control.label,
                p.foreground,
            );
        }
    } else {
        let tile_width = toolbar.width / offline_labels.len();
        for (index, label) in offline_labels.iter().enumerate() {
            let x = toolbar.x + index * tile_width + 3;
            let width = tile_width.saturating_sub(6);
            canvas.fill_rect(x, toolbar.y + 5, width, toolbar.height - 10, p.background);
            canvas.stroke_rect(x, toolbar.y + 5, width, toolbar.height - 10, 1, p.border);
            locked_label(
                canvas,
                x + 5,
                toolbar.y + 22,
                width.saturating_sub(10),
                label,
                p.muted,
            );
        }
    }
}

fn draw_locked_details(
    canvas: &mut Canvas<'_>,
    p: Palette,
    info_x: usize,
    info_w: usize,
    details_y: usize,
) {
    locked_label(
        canvas,
        info_x,
        details_y + 18,
        info_w,
        "Session Details",
        p.foreground,
    );
    for (index, text) in [
        "Duration        --",
        "Resolution      --",
        "Frame rate      --",
        "Bandwidth       --",
        "Codec           --",
        "Encryption      --",
    ]
    .iter()
    .enumerate()
    {
        locked_label(
            canvas,
            info_x,
            details_y + 45 + index * 22,
            info_w,
            text,
            p.muted,
        );
    }
}

fn draw_locked_action_buttons(
    canvas: &mut Canvas<'_>,
    p: Palette,
    info_x: usize,
    info_w: usize,
    actions_y: usize,
) {
    locked_label(
        canvas,
        info_x,
        actions_y + 16,
        info_w,
        "Actions  /  Unavailable",
        p.foreground,
    );
    for (index, text) in ["File Transfer", "Remote Reboot", "Clipboard", "Unattended"]
        .iter()
        .enumerate()
    {
        let columns = 2;
        let cell_w = info_w / columns;
        let x = info_x + index % columns * cell_w + 2;
        let y = actions_y + 37 + index / columns * 37;
        let button_width = cell_w.saturating_sub(8);
        canvas.fill_rect(x, y, button_width, 31, p.background);
        canvas.stroke_rect(x, y, button_width, 31, 1, p.border);
        locked_label(
            canvas,
            x + 5,
            y + 12,
            button_width.saturating_sub(10),
            text,
            p.muted,
        );
    }
}

fn draw_locked_inspector(canvas: &mut Canvas<'_>, layout: &LockedDashboardLayout, p: Palette) {
    let inspector = layout.inspector;
    // Right cards. Values remain unavailable until verified by transport.
    let first = inspector.height * 36 / 100;
    let second = inspector.height * 35 / 100;
    let status_y = inspector.y + 5;
    let details_y = status_y + first + 6;
    let actions_y = details_y + second + 6;
    locked_frame(
        canvas,
        inspector.x + 6,
        status_y,
        inspector.width - 12,
        first,
        p,
    );
    locked_frame(
        canvas,
        inspector.x + 6,
        details_y,
        inspector.width - 12,
        second,
        p,
    );
    locked_frame(
        canvas,
        inspector.x + 6,
        actions_y,
        inspector.width - 12,
        inspector.y + inspector.height - actions_y - 5,
        p,
    );
    let info_x = inspector.x + 20;
    let info_w = inspector.width.saturating_sub(40);
    locked_label(
        canvas,
        info_x,
        status_y + 18,
        info_w,
        "Connection Status",
        p.foreground,
    );
    canvas.dot(info_x + 5, status_y + 47, 4, p.muted);
    locked_label(
        canvas,
        info_x + 17,
        status_y + 43,
        info_w - 17,
        "No verified connection",
        p.muted,
    );
    for (index, text) in [
        "Path: unavailable",
        "Latency: unavailable",
        "Relay: not verified",
    ]
    .iter()
    .enumerate()
    {
        locked_label(
            canvas,
            info_x,
            status_y + 72 + index * 25,
            info_w,
            text,
            p.muted,
        );
    }
    draw_locked_details(canvas, p, info_x, info_w, details_y);
    draw_locked_action_buttons(canvas, p, info_x, info_w, actions_y);
}

// Enterprise Premium V7: real native software rendering matching the owner-locked master image.
fn premium_panel(
    canvas: &mut Canvas<'_>,
    rect: crate::layout::DashboardRect,
    p: Palette,
    accent: bool,
) {
    // Rounded native panel and its restrained edge lighting. The master
    // image is not used as a fake clickable background; these remain real
    // per-control native surfaces with shared pointer geometry.
    canvas.rounded_gradient_panel(
        rect.x,
        rect.y,
        rect.width,
        rect.height,
        0x12_0f_1b,
        0x09_0d_18,
        if accent { 0xb9_25_4b } else { p.border },
    );
    canvas.h_line(
        rect.x + 16,
        rect.y + 1,
        rect.width.saturating_sub(32),
        0x43_34_4f,
    );
    if accent {
        canvas.soft_glow(
            rect.x + rect.width / 2,
            rect.y + rect.height.saturating_sub(5),
            rect.width / 2,
            53,
            0xf7_19_4a,
            0.62,
        );
        canvas.h_line(
            rect.x + 22,
            rect.y + rect.height.saturating_sub(2),
            rect.width.saturating_sub(44),
            0xee_27_57,
        );
    }
}

// Decorative pixel-wave math is bounded by the 260px native navigation card.
// Only this non-security rasterizer intentionally converts pixel positions to
// floating point and back; authentication, hitboxes and metrics remain strict.
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::suboptimal_flops
)]
fn draw_premium_sidebar_wave(canvas: &mut Canvas<'_>, nav: crate::layout::DashboardRect) {
    if nav.width < 20 || nav.height < 220 {
        return;
    }
    let bottom = nav.y + nav.height;
    let wave_top = bottom.saturating_sub(185);
    let width = nav.width.saturating_sub(2);
    for trail in 0..10 {
        let trail_offset = trail as f32 * 6.5;
        for x in 0..width {
            let progress = x as f32 / width as f32;
            let swell = (progress * 3.7 + trail as f32 * 0.16).sin();
            let y_local =
                90.0 - 58.0 * progress + swell * (17.0 + trail_offset * 0.2) + trail_offset;
            if y_local.is_sign_negative() {
                continue;
            }
            let y = wave_top.saturating_add(y_local as usize);
            if y >= nav.y && y < bottom && y < canvas.height {
                let color = if trail < 3 {
                    0x9f_13_33
                } else if trail < 6 {
                    0x5f_11_2e
                } else {
                    0x35_11_26
                };
                canvas.fill_rect(nav.x + x, y, 1, 1, color);
            }
        }
    }
}

fn draw_reference_icon(
    canvas: &mut Canvas<'_>,
    icon: PremiumIcon,
    destination: (usize, usize, usize, usize),
    color: u32,
) {
    let (_, _, width, height) = destination;
    let Ok(w) = u32::try_from(width) else {
        return;
    };
    let Ok(h) = u32::try_from(height) else {
        return;
    };
    if w == 0 || h == 0 || w > 128 || h > 128 {
        return;
    }
    let image = premium_icons::raster(icon, w, h, color);
    canvas.image_rgba(destination, (width, height), image.as_raw());
}

fn draw_enlarged_icon(
    canvas: &mut Canvas<'_>,
    x: usize,
    y: usize,
    color: u32,
    icon: PremiumIcon,
    size: usize,
    _fallback: impl FnOnce(&mut Canvas<'_>, usize, usize, u32),
) {
    draw_reference_icon(
        canvas,
        icon,
        (x + 23 - size / 2, y + 22 - size / 2, size, size),
        color,
    );
}

fn draw_home_icon(canvas: &mut Canvas<'_>, x: usize, y: usize, color: u32) {
    canvas.fill_rect(x + 5, y + 1, 4, 2, color);
    canvas.fill_rect(x + 3, y + 3, 8, 2, color);
    canvas.fill_rect(x + 1, y + 5, 12, 2, color);
    canvas.fill_rect(x + 2, y + 7, 10, 6, color);
    canvas.fill_rect(x + 5, y + 9, 4, 4, 0x14_17_24);
}

fn draw_monitor_icon(canvas: &mut Canvas<'_>, x: usize, y: usize, w: usize, h: usize, color: u32) {
    canvas.stroke_rect(x, y, w, h, 1, color);
    let neck_h = 2.min(h);
    let neck_x = x + w / 2;
    canvas.fill_rect(neck_x.saturating_sub(1), y + h, 2, neck_h, color);
    let base_w = (w / 2).max(4);
    canvas.h_line(
        neck_x.saturating_sub(base_w / 2),
        y + h + neck_h,
        base_w,
        color,
    );
}

fn draw_devices_icon(canvas: &mut Canvas<'_>, x: usize, y: usize, color: u32) {
    canvas.stroke_rect(x, y, 13, 9, 1, color);
    canvas.h_line(x - 1, y + 9, 15, color);
}

fn draw_dual_monitors_icon(canvas: &mut Canvas<'_>, x: usize, y: usize, color: u32) {
    canvas.stroke_rect(x, y + 3, 9, 7, 1, color);
    canvas.stroke_rect(x + 5, y, 9, 7, 1, color);
}

fn draw_folder_icon(canvas: &mut Canvas<'_>, x: usize, y: usize, color: u32) {
    canvas.fill_rect(x, y + 2, 5, 2, color);
    canvas.fill_rect(x, y + 4, 14, 8, color);
    canvas.fill_rect(x + 2, y + 6, 10, 5, 0x14_17_22);
}

fn draw_layers_icon(canvas: &mut Canvas<'_>, x: usize, y: usize, color: u32) {
    canvas.stroke_rect(x + 3, y, 10, 7, 1, color);
    canvas.stroke_rect(x, y + 4, 10, 7, 1, color);
}

fn draw_users_icon(canvas: &mut Canvas<'_>, x: usize, y: usize, color: u32) {
    canvas.dot(x + 5, y + 3, 3, color);
    canvas.fill_rect(x + 1, y + 7, 8, 5, color);
    canvas.dot(x + 10, y + 4, 2, color);
    canvas.fill_rect(x + 9, y + 7, 4, 4, color);
}

fn draw_shield_icon(canvas: &mut Canvas<'_>, x: usize, y: usize, color: u32) {
    canvas.h_line(x + 1, y, 10, color);
    canvas.fill_rect(x, y + 1, 1, 6, color);
    canvas.fill_rect(x + 11, y + 1, 1, 6, color);
    canvas.fill_rect(x + 1, y + 7, 2, 2, color);
    canvas.fill_rect(x + 9, y + 7, 2, 2, color);
    canvas.fill_rect(x + 3, y + 9, 2, 2, color);
    canvas.fill_rect(x + 7, y + 9, 2, 2, color);
    canvas.fill_rect(x + 5, y + 11, 2, 2, color);
    canvas.dot(x + 6, y + 5, 2, color);
}

fn draw_id_card_icon(canvas: &mut Canvas<'_>, x: usize, y: usize, color: u32) {
    canvas.stroke_rect(x, y + 1, 14, 10, 1, color);
    canvas.dot(x + 4, y + 5, 2, color);
    canvas.h_line(x + 8, y + 4, 4, color);
    canvas.h_line(x + 8, y + 7, 4, color);
}

fn draw_key_icon(canvas: &mut Canvas<'_>, x: usize, y: usize, color: u32) {
    canvas.stroke_rect(x, y + 1, 6, 6, 1, color);
    canvas.h_line(x + 5, y + 4, 7, color);
    canvas.v_line(x + 9, y + 4, 3, color);
    canvas.v_line(x + 11, y + 4, 2, color);
}

fn draw_chart_icon(canvas: &mut Canvas<'_>, x: usize, y: usize, color: u32) {
    canvas.fill_rect(x + 1, y + 7, 2, 5, color);
    canvas.fill_rect(x + 5, y + 4, 2, 8, color);
    canvas.fill_rect(x + 9, y + 1, 2, 11, color);
}

fn draw_gear_icon(canvas: &mut Canvas<'_>, x: usize, y: usize, color: u32) {
    canvas.dot(x + 6, y + 6, 4, color);
    canvas.dot(x + 6, y + 6, 2, 0x0d_11_19);
    canvas.fill_rect(x + 5, y, 2, 12, color);
    canvas.fill_rect(x, y + 5, 12, 2, color);
}

fn draw_bell_icon(canvas: &mut Canvas<'_>, x: usize, y: usize, color: u32) {
    canvas.fill_rect(x + 4, y + 1, 4, 2, color);
    canvas.fill_rect(x + 2, y + 3, 8, 6, color);
    canvas.fill_rect(x, y + 9, 12, 2, color);
    canvas.fill_rect(x + 5, y + 11, 2, 2, color);
}

fn draw_help_icon(canvas: &mut Canvas<'_>, x: usize, y: usize, color: u32) {
    canvas.dot(x + 6, y + 6, 6, color);
    canvas.dot(x + 6, y + 6, 4, 0x0b_0d_17);
    canvas.fill_rect(x + 5, y + 3, 3, 2, color);
    canvas.fill_rect(x + 6, y + 5, 2, 2, color);
    canvas.dot(x + 6, y + 9, 1, color);
}

#[allow(dead_code)]
fn draw_window_controls(canvas: &mut Canvas<'_>, x: usize, y: usize, color: u32) {
    canvas.h_line(x, y + 10, 8, color);
    canvas.stroke_rect(x + 16, y + 3, 8, 8, 1, color);
    for d in 0..8 {
        canvas.fill_rect(x + 32 + d, y + 3 + d, 1, 1, color);
        canvas.fill_rect(x + 39 - d, y + 3 + d, 1, 1, color);
    }
}

fn draw_waveform_icon(canvas: &mut Canvas<'_>, x: usize, y: usize, color: u32) {
    canvas.fill_rect(x + 1, y + 5, 2, 4, color);
    canvas.fill_rect(x + 4, y + 2, 2, 10, color);
    canvas.fill_rect(x + 7, y, 2, 14, color);
    canvas.fill_rect(x + 10, y + 3, 2, 8, color);
    canvas.fill_rect(x + 13, y + 6, 2, 2, color);
}

fn draw_clipboard_icon(canvas: &mut Canvas<'_>, x: usize, y: usize, color: u32) {
    canvas.stroke_rect(x + 1, y + 2, 11, 12, 1, color);
    canvas.fill_rect(x + 3, y, 7, 3, color);
    canvas.h_line(x + 4, y + 6, 5, color);
    canvas.h_line(x + 4, y + 9, 5, color);
}

fn draw_record_icon(canvas: &mut Canvas<'_>, x: usize, y: usize, color: u32) {
    canvas.dot(x + 6, y + 6, 6, color);
    canvas.dot(x + 6, y + 6, 4, 0x14_17_24);
    canvas.dot(x + 6, y + 6, 2, 0xf7_19_3b);
}

fn draw_infinity_icon(canvas: &mut Canvas<'_>, x: usize, y: usize, color: u32) {
    canvas.stroke_rect(x, y + 3, 6, 6, 1, color);
    canvas.stroke_rect(x + 6, y + 3, 6, 6, 1, color);
}

fn draw_power_icon(canvas: &mut Canvas<'_>, x: usize, y: usize, color: u32) {
    canvas.dot(x + 6, y + 6, 6, color);
    canvas.dot(x + 6, y + 6, 4, 0x17_1a_27);
    canvas.v_line(x + 6, y + 1, 5, color);
}

fn draw_terminal_icon(canvas: &mut Canvas<'_>, x: usize, y: usize, color: u32) {
    canvas.stroke_rect(x, y + 1, 14, 11, 1, color);
    canvas.fill_rect(x + 3, y + 4, 2, 1, color);
    canvas.fill_rect(x + 4, y + 5, 2, 1, color);
    canvas.fill_rect(x + 3, y + 6, 2, 1, color);
    canvas.h_line(x + 7, y + 8, 4, color);
}

fn draw_upload_icon(canvas: &mut Canvas<'_>, x: usize, y: usize, color: u32) {
    canvas.h_line(x + 1, y + 10, 12, color);
    canvas.v_line(x + 7, y + 2, 7, color);
    canvas.fill_rect(x + 5, y + 4, 2, 1, color);
    canvas.fill_rect(x + 8, y + 4, 2, 1, color);
}

fn draw_document_icon(canvas: &mut Canvas<'_>, x: usize, y: usize, color: u32) {
    canvas.stroke_rect(x + 1, y + 1, 10, 12, 1, color);
    canvas.h_line(x + 3, y + 4, 6, color);
    canvas.h_line(x + 3, y + 7, 6, color);
    canvas.h_line(x + 3, y + 10, 4, color);
}

fn draw_user_plus_icon(canvas: &mut Canvas<'_>, x: usize, y: usize, color: u32) {
    canvas.dot(x + 4, y + 4, 3, color);
    canvas.fill_rect(x + 1, y + 8, 7, 4, color);
    canvas.v_line(x + 11, y + 4, 5, color);
    canvas.h_line(x + 9, y + 6, 5, color);
}

#[allow(
    clippy::too_many_lines,
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::suboptimal_flops,
    clippy::match_same_arms
)]
// Artwork only: approved V7 reference pixels are permitted exclusively
// in immutable static UI regions. Never copy sample IDs, passwords, license
// status, session data or relay health from the design mockup.
fn approved_v7_static_chrome() -> Option<&'static crate::brand::BrandImage> {
    static SKIN: OnceLock<Option<crate::brand::BrandImage>> = OnceLock::new();
    SKIN.get_or_init(|| {
        let art = image::load_from_memory(include_bytes!(
            "../../../docs/design/OMNIDESK_ENTERPRISE_V7_APPROVED_MASTER.png"
        ))
        .ok()?
        .into_rgba8();
        let (width, height) = art.dimensions();
        if (width, height) != (1672, 941) {
            return None;
        }
        Some(crate::brand::BrandImage {
            width,
            height,
            rgba: art.into_raw(),
        })
    })
    .as_ref()
}

fn approved_v7_skin_allow(x: usize, y: usize) -> bool {
    // Only immutable brand and decorative art may cover native UI.
    y < 70 || ((263..1290).contains(&x) && (70..249).contains(&y))
}

// Copy *only bright glyph/illustration pixels* from the reference in static
// section-title zones, not the differently-colored card background. This
// prevents sharp rectangular bands while preserving pixel-exact owner font
// artwork. Lower title regions stop before fake (12) device count/View All.
fn draw_approved_v7_static_chrome(canvas: &mut Canvas<'_>, _presentation: &PresentationModel) {
    if (canvas.width, canvas.height) != (1672, 941) {
        return;
    }
    let Some(art) = approved_v7_static_chrome() else {
        return;
    };
    for y in 0..canvas.height {
        let row_offset = y * canvas.width;
        for x in 0..canvas.width {
            if !approved_v7_skin_allow(x, y) {
                continue;
            }
            let pixel_index = row_offset + x;
            let source_index = pixel_index * 4;
            let alpha = art.rgba[source_index + 3];
            if alpha == 0 {
                continue;
            }
            let rgb = (u32::from(art.rgba[source_index]) << 16)
                | (u32::from(art.rgba[source_index + 1]) << 8)
                | u32::from(art.rgba[source_index + 2]);
            if alpha == u8::MAX {
                canvas.pixels[pixel_index] = rgb;
            } else {
                canvas.blend_coverage(
                    i32::try_from(x).unwrap_or(i32::MAX),
                    i32::try_from(y).unwrap_or(i32::MAX),
                    rgb,
                    f32::from(alpha) / 255.0,
                );
            }
        }
    }
}

fn premium_input(
    canvas: &mut Canvas<'_>,
    rect: crate::layout::DashboardRect,
    focused: bool,
    p: Palette,
) {
    canvas.rounded_panel(
        rect.x,
        rect.y,
        rect.width,
        rect.height,
        7,
        0x19_1c_29,
        if focused { p.accent } else { 0x3a_40_53 },
    );
}

#[allow(clippy::too_many_lines)]
fn draw_premium_workflows(
    canvas: &mut Canvas<'_>,
    presentation: &PresentationModel,
    layout: &crate::PremiumDashboardLayout,
    p: Palette,
) {
    let share = layout.share;
    let connect = layout.connect;
    for (rect, icon, title, description) in [
        (
            share,
            PremiumIcon::Share,
            "This Device (Share Access)",
            "Allow others to securely connect to this device.",
        ),
        (
            connect,
            PremiumIcon::Link,
            "Connect to Remote Device",
            "Access and control a remote device securely.",
        ),
    ] {
        premium_panel(canvas, rect, p, true);
        draw_reference_icon(canvas, icon, (rect.x + 18, rect.y + 12, 42, 42), p.accent);
        canvas.text_clipped(
            rect.x + 74,
            rect.y + 8,
            title,
            2,
            rect.width.saturating_sub(94),
            p.foreground,
        );
        canvas.text_clipped(
            rect.x + 74,
            rect.y + 36,
            description,
            1,
            rect.width.saturating_sub(94),
            0xb9_be_cb,
        );
    }
    let local = layout.local_id_input();
    canvas.text(share.x + 28, share.y + 67, "Your Device ID", 1, 0xd0_d6_e3);
    premium_input(canvas, local, false, p);
    let id = if presentation.local_device_id.is_empty() {
        "Not initialized"
    } else {
        &presentation.local_device_id
    };
    canvas.text_clipped(
        local.x + 16,
        local.y + 2,
        id,
        6,
        local.width.saturating_sub(74),
        p.foreground,
    );
    let copy = layout.local_id_copy();
    draw_reference_icon(
        canvas,
        PremiumIcon::Copy,
        (copy.x + 10, copy.y + 8, 24, 24),
        p.foreground,
    );

    canvas.text(
        share.x + 28,
        share.y + 137,
        "Session Password",
        1,
        0xd0_d6_e3,
    );
    let password = layout.host_password_input();
    premium_input(canvas, password, false, p);
    if presentation.host_session_password.is_empty()
        || presentation.host_session_password == "--------"
    {
        canvas.text(
            password.x + 16,
            password.y + 10,
            "Not initialized",
            1,
            p.muted,
        );
    } else if presentation.host_password_visible {
        canvas.text_clipped(
            password.x + 16,
            password.y + 10,
            &presentation.host_session_password,
            1,
            password.width.saturating_sub(92),
            p.foreground,
        );
    } else {
        for index in 0..8 {
            canvas.dot(
                password.x + 20 + index * 14,
                password.y + 20,
                3,
                p.foreground,
            );
        }
    }
    let pwd_copy = layout.host_password_copy();
    draw_reference_icon(
        canvas,
        PremiumIcon::Copy,
        (pwd_copy.x + 4, pwd_copy.y + 9, 22, 22),
        p.foreground,
    );
    let eye = layout.host_password_eye();
    draw_reference_icon(
        canvas,
        PremiumIcon::Eye,
        (eye.x + 3, eye.y + 9, 22, 22),
        p.foreground,
    );
    let refresh = layout.host_password_refresh();
    premium_input(canvas, refresh, false, p);
    draw_reference_icon(
        canvas,
        PremiumIcon::Refresh,
        (refresh.x + 10, refresh.y + 9, 22, 22),
        p.foreground,
    );
    let switch = layout.remote_control_toggle();
    canvas.rounded_panel(
        switch.x,
        switch.y,
        switch.width,
        switch.height,
        12,
        if presentation.allow_remote_control {
            p.accent
        } else {
            0x32_37_47
        },
        0x54_58_67,
    );
    let dot_x = if presentation.allow_remote_control {
        switch.x + switch.width - 12
    } else {
        switch.x + 12
    };
    canvas.dot(dot_x, switch.y + 12, 10, p.foreground);
    canvas.text(
        share.x + 89,
        share.y + 217,
        "Allow remote control",
        5,
        p.foreground,
    );
    canvas.text_clipped(
        share.x + 89,
        share.y + 238,
        if presentation.allow_remote_control {
            "Incoming control enabled; approval required."
        } else {
            "Incoming control is disabled."
        },
        1,
        share.width.saturating_sub(109),
        0xb9_be_cb,
    );

    let remote = layout.remote_id_input();
    canvas.text(
        connect.x + 28,
        connect.y + 67,
        "Remote Device ID",
        1,
        0xd0_d6_e3,
    );
    premium_input(canvas, remote, presentation.remote_id_focused, p);
    let remote_id = if presentation.remote_id_input.is_empty() {
        "Enter device ID"
    } else {
        &presentation.remote_id_input
    };
    canvas.text_clipped(
        remote.x + 14,
        remote.y + 10,
        remote_id,
        1,
        remote.width.saturating_sub(70),
        if presentation.remote_id_input.is_empty() {
            p.muted
        } else {
            p.foreground
        },
    );
    draw_reference_icon(
        canvas,
        PremiumIcon::Copy,
        (remote.x + remote.width - 33, remote.y + 8, 24, 24),
        p.foreground,
    );
    canvas.text(connect.x + 28, connect.y + 137, "Password", 1, 0xd0_d6_e3);
    let password = layout.remote_password_input();
    premium_input(canvas, password, presentation.remote_password_focused, p);
    if presentation.remote_password_input.is_empty() {
        canvas.text(
            password.x + 14,
            password.y + 10,
            "Enter session password",
            1,
            p.muted,
        );
    } else if presentation.remote_password_visible {
        canvas.text_clipped(
            password.x + 14,
            password.y + 10,
            &presentation.remote_password_input,
            1,
            password.width.saturating_sub(62),
            p.foreground,
        );
    } else {
        let max_dots = password.width.saturating_sub(66) / 14;
        for index in 0..presentation.remote_password_input.len().min(max_dots) {
            canvas.dot(
                password.x + 18 + index * 14,
                password.y + 20,
                3,
                p.foreground,
            );
        }
    }
    let eye = layout.remote_password_eye();
    draw_reference_icon(
        canvas,
        PremiumIcon::Eye,
        (eye.x + 3, eye.y + 9, 22, 22),
        p.foreground,
    );
    let button = layout.remote_connect_button();
    canvas.rounded_gradient_panel(
        button.x,
        button.y,
        button.width,
        button.height,
        0x23_29_37,
        0x14_18_24,
        0x37_42_52,
    );
    canvas.text_centered(
        button.x,
        button.y + 7,
        button.width,
        "Connect Securely",
        2,
        0xa0_ae_c0,
    );
}

fn draw_premium_authorization_view(
    canvas: &mut Canvas<'_>,
    presentation: &PresentationModel,
    layout: &crate::PremiumDashboardLayout,
    p: Palette,
) {
    use omnidesk_core::product_shell::PrimaryView;
    let area = crate::layout::DashboardRect {
        x: layout.share.x,
        y: layout.share.y,
        width: layout.features.width,
        height: layout.devices.y + layout.devices.height - layout.share.y,
    };
    canvas.fill_rect(area.x, area.y, area.width, area.height, p.background);
    premium_panel(canvas, area, p, false);
    let prompt = presentation.primary_view == PrimaryView::PermissionPrompt;
    canvas.text(
        area.x + 28,
        area.y + 22,
        if prompt {
            "Incoming session approval"
        } else {
            "Session controls"
        },
        2,
        p.foreground,
    );
    canvas.text_clipped(
        area.x + 28,
        area.y + 62,
        if prompt {
            "Verify the requesting device before approving. Deny keeps remote control closed."
        } else {
            "Remote video is not available in this build. No desktop frame is shown as verified."
        },
        1,
        area.width - 56,
        p.muted,
    );
    for (index, detail) in presentation.details.iter().take(7).enumerate() {
        canvas.text_clipped(
            area.x + 28,
            area.y + 106 + index * 32,
            detail,
            1,
            area.width - 56,
            p.foreground,
        );
    }
    let rectangles = crate::control_rects_for(presentation, canvas.width, canvas.height);
    for (control, rect) in presentation.controls.iter().zip(rectangles) {
        let danger = matches!(
            control.action,
            crate::DesktopAction::DenyPermission | crate::DesktopAction::Disconnect
        );
        canvas.rounded_panel(
            rect.x,
            rect.y,
            rect.width,
            rect.height,
            8,
            if danger { 0x68_17_29 } else { 0x23_29_37 },
            if danger { p.danger } else { p.border },
        );
        canvas.text_centered(
            rect.x + 8,
            rect.y + 9,
            rect.width.saturating_sub(16),
            &control.label,
            1,
            if control.enabled {
                p.foreground
            } else {
                p.muted
            },
        );
    }
}

// Read-only view composition and status feedback share one ordered paint pass.
#[allow(clippy::too_many_lines)]
fn draw_premium_view_feedback(
    canvas: &mut Canvas<'_>,
    presentation: &PresentationModel,
    layout: &crate::PremiumDashboardLayout,
    p: Palette,
) {
    use omnidesk_core::product_shell::{NavTab, PrimaryView};
    if presentation.primary_view != PrimaryView::Devices {
        draw_premium_authorization_view(canvas, presentation, layout, p);
        return;
    }
    let secondary = presentation.nav_tab != NavTab::Devices;
    if secondary || presentation.help_open {
        let area = crate::layout::DashboardRect {
            x: layout.share.x,
            y: layout.share.y,
            width: layout.features.width,
            height: layout.devices.y + layout.devices.height - layout.share.y,
        };
        canvas.fill_rect(area.x, area.y, area.width, area.height, p.background);
        premium_panel(canvas, area, p, false);
        let (title, lines): (&str, Vec<&str>) = if presentation.help_open {
            (
                "Help & information",
                vec![
                    "Share access: copy this Device ID and use the temporary session password.",
                    "Incoming control requires explicit consent and a verified peer.",
                    "Remote connections, relay and commercial release still require independent verification.",
                    "Use the close button or Help icon to return.",
                ],
            )
        } else {
            match presentation.nav_tab {
                NavTab::Settings => (
                    "Preferences",
                    vec![
                        "Theme: owner-locked V7 dark / KMJ red.",
                        "Native Windows fonts and canonical DPI scaling are active.",
                        "No system or security settings were changed.",
                    ],
                ),
                NavTab::FileTransfer => (
                    "File transfer",
                    vec![
                        "No authenticated transfer session is active.",
                        "File selection and transfer require an authorized peer session.",
                        "Return to Dashboard to start a verified connection.",
                    ],
                ),
                NavTab::Security => (
                    "Security & access",
                    vec![
                        "No authenticated remote session is active.",
                        "Peer identity, licensing and local consent remain required.",
                        "Unattended access is not enabled by this screen.",
                    ],
                ),
                NavTab::Connections => (
                    "Sessions",
                    vec![
                        "No verified session history is available.",
                        "No sample devices, connection times or performance metrics are shown.",
                    ],
                ),
                _ => (
                    "Unavailable",
                    vec!["This feature is not connected to a verified backend."],
                ),
            }
        };
        canvas.text(area.x + 28, area.y + 22, title, 2, p.foreground);
        let mut y = area.y + 70;
        if presentation.help_open {
            if let Some(notice) = &presentation.notice {
                canvas.text_clipped(area.x + 28, y, notice, 1, area.width - 80, p.foreground);
                y += 42;
            }
        }
        for line in lines {
            canvas.text_clipped(area.x + 28, y, line, 1, area.width - 80, p.muted);
            y += 32;
        }
        if presentation.help_open {
            for detail in presentation
                .details
                .iter()
                .filter(|line| !line.starts_with("Notice:"))
                .take(4)
            {
                canvas.text_clipped(area.x + 28, y, detail, 1, area.width - 80, p.muted);
                y += 30;
            }
            let close = layout.information_close();
            canvas.rounded_panel(
                close.x,
                close.y,
                close.width,
                close.height,
                6,
                0x23_29_37,
                p.border,
            );
            canvas.text_centered(close.x, close.y + 3, close.width, "X", 1, p.foreground);
        }
    } else if let Some(notice) = &presentation.notice {
        let x = layout.hero.x + 24;
        let y = layout.hero.y + layout.hero.height - 38;
        canvas.rounded_panel(x, y, layout.hero.width - 48, 30, 6, 0x17_1b_29, p.border);
        canvas.text_clipped(
            x + 12,
            y + 5,
            notice,
            1,
            layout.hero.width - 72,
            p.foreground,
        );
    }
}

// The owner-locked V7 renderer is a legacy single-pass geometry draw.
// Split only together with shared pointer and accessibility hitboxes.
#[allow(clippy::too_many_lines)]
fn draw_premium_dashboard(
    canvas: &mut Canvas<'_>,
    presentation: &PresentationModel,
    layout: &crate::PremiumDashboardLayout,
    p: Palette,
) {
    use omnidesk_core::product_shell::NavTab;

    canvas.pixels.fill(p.background);

    // 1. Top Chrome Header
    canvas.fill_rect(0, 0, canvas.width, layout.header_height, 0x0b_0d_17);
    canvas.h_line(0, layout.header_height - 1, canvas.width, 0x6e_17_34);
    if let Some(mark) = official_kmj_mark() {
        canvas.image_rgba(
            (32, 9, 60, 52),
            (
                usize::try_from(mark.width).unwrap_or(0),
                usize::try_from(mark.height).unwrap_or(0),
            ),
            &mark.rgba,
        );
    }
    // Exactly one owner-approved company brand lockup: dominant red KMJ,
    // white TECHNO, unchanged tagline, and a separate product wordmark.
    canvas.text(100, 13, "KMJ", 2, p.accent);
    canvas.text(160, 13, "TECHNO", 2, p.foreground);
    canvas.text(101, 45, "INNOVATE | BUILD | SCALE", 1, p.muted);
    canvas.fill_rect(303, 13, 2, 46, p.accent);
    canvas.text(337, 14, "OmniDesk", 3, p.foreground);
    canvas.text(510, 15, "TM", 1, 0x99_a3_b3);
    canvas.rounded_panel(536, 21, 95, 27, 7, 0x85_12_2d, p.accent);
    canvas.text(550, 27, "Enterprise", 1, p.foreground);
    locked_label(
        canvas,
        653,
        30,
        canvas.width.saturating_sub(840),
        "Unified Remote Access & Support Platform",
        0xa0_ab_bc,
    );

    // Top Right Icons: Bell with notification count 1, Help, Settings, Window Controls
    let bell_x = canvas.width.saturating_sub(352);
    draw_bell_icon(canvas, bell_x, 26, 0xcb_d2_df);
    canvas.dot(bell_x + 10, 22, 4, 0xf7_19_3b);
    canvas.v_line(bell_x + 10, 20, 4, 0xff_ff_ff);

    let help_x = canvas.width.saturating_sub(290);
    draw_help_icon(canvas, help_x, 25, 0xcb_d2_df);

    let gear_x = canvas.width.saturating_sub(228);
    draw_gear_icon(canvas, gear_x, 25, 0xcb_d2_df);

    let sep_x = canvas.width.saturating_sub(172);
    canvas.v_line(sep_x, 22, 24, 0x22_28_3a);

    draw_window_controls(canvas, canvas.width.saturating_sub(140), 25, 0x8a_95_a6);

    // 2. Left Navigation Rail
    let nav = layout.navigation;
    canvas.fill_rect(nav.x, nav.y, nav.width, nav.height, p.surface);
    canvas.fill_rect(nav.width.saturating_sub(1), nav.y, 1, nav.height, p.border);
    if let Some((source_width, source_height, rgba)) = approved_v7_sidebar_wave_art() {
        canvas.image_rgba(
            (
                nav.x,
                nav.y + 630,
                nav.width,
                nav.height.saturating_sub(630),
            ),
            (*source_width, *source_height),
            rgba,
        );
    } else {
        draw_premium_sidebar_wave(canvas, nav);
    }
    let nav_labels = [
        "Dashboard",
        "Remote Access",
        "My Devices",
        "Sessions",
        "File Transfer",
        "Multi-Monitor",
        "Collaboration",
        "Security & Access",
        "Users & Teams",
        "Licensing",
        "Reports & Logs",
        "Settings",
    ];
    for (i, label) in nav_labels.iter().enumerate() {
        let rect = layout.nav_row(i);
        let selected = match presentation.nav_tab {
            NavTab::Connections => i == 3,
            NavTab::FileTransfer => i == 4,
            NavTab::Security => i == 7,
            NavTab::Settings => i == 11,
            _ => i == 0,
        };
        let available = matches!(i, 0 | 1 | 2 | 3 | 4 | 7 | 11);
        if selected {
            canvas.rounded_gradient_panel(
                rect.x + 8,
                rect.y,
                rect.width.saturating_sub(16),
                rect.height,
                0xed_12_36,
                0x94_07_20,
                0xf0_35_52,
            );
        }

        let icon_color = if selected || available {
            p.foreground
        } else {
            p.muted
        };
        let icon_x = rect.x + 24;
        let icon_y = rect.y + 1;
        draw_enlarged_icon(
            canvas,
            icon_x,
            icon_y,
            icon_color,
            match i {
                0 => PremiumIcon::Home,
                1 => PremiumIcon::Monitor,
                2 => PremiumIcon::Devices,
                3 => PremiumIcon::Sessions,
                4 => PremiumIcon::Folder,
                5 => PremiumIcon::MultiMonitor,
                6 => PremiumIcon::Collaboration,
                7 => PremiumIcon::Shield,
                8 => PremiumIcon::Users,
                9 => PremiumIcon::Key,
                10 => PremiumIcon::Chart,
                _ => PremiumIcon::Gear,
            },
            30,
            |glyph, gx, gy, color| match i {
                0 => draw_home_icon(glyph, gx, gy, color),
                1 => draw_monitor_icon(glyph, gx, gy, 13, 9, color),
                2 => draw_devices_icon(glyph, gx, gy, color),
                3 => draw_layers_icon(glyph, gx, gy, color),
                4 => draw_folder_icon(glyph, gx, gy, color),
                5 => draw_dual_monitors_icon(glyph, gx, gy, color),
                6 => draw_users_icon(glyph, gx, gy, color),
                7 => draw_shield_icon(glyph, gx, gy, color),
                8 => draw_id_card_icon(glyph, gx, gy, color),
                9 => draw_key_icon(glyph, gx, gy, color),
                10 => draw_chart_icon(glyph, gx, gy, color),
                _ => draw_gear_icon(glyph, gx, gy, color),
            },
        );

        canvas.text_clipped(
            rect.x + 84,
            rect.y + 7,
            label,
            if selected { 2 } else { 4 },
            rect.width.saturating_sub(90),
            if selected {
                p.foreground
            } else if available {
                0xd0_d5_e2
            } else {
                0x85_8d_9e
            },
        );
        if !available {
            canvas.text(rect.x + 84, rect.y + 28, "Unavailable", 1, p.muted);
        }
    }
    locked_label(
        canvas,
        nav.x + 20,
        nav.y + nav.height.saturating_sub(25),
        nav.width.saturating_sub(40),
        concat!("v", env!("CARGO_PKG_VERSION"), " - pre-alpha"),
        0x78_82_94,
    );

    // 3. Hero Banner
    let hero = layout.hero;
    canvas.rounded_gradient_panel(
        hero.x,
        hero.y,
        hero.width,
        hero.height,
        0x14_17_24,
        0x0a_0c_14,
        0x5a_14_2a,
    );
    // Exact crop from the owner-locked reference with glowing globe and monitors.
    if let Some((source_width, source_height, rgba)) = approved_v7_hero_art() {
        let display_width = hero.width.min(640);
        canvas.image_rgba(
            (
                hero.x + hero.width.saturating_sub(display_width + 4),
                hero.y + 1,
                display_width,
                hero.height.saturating_sub(2),
            ),
            (*source_width, *source_height),
            rgba,
        );
    }

    canvas.text(hero.x + 24, hero.y + 26, "KMJ", 3, 0xff_20_4e);
    canvas.text(hero.x + 94, hero.y + 26, "OmniDesk", 3, p.foreground);
    canvas.text(hero.x + 238, hero.y + 24, "TM", 1, 0x90_9a_ac);
    locked_label(
        canvas,
        hero.x + 26,
        hero.y + 78,
        hero.width.saturating_sub(660),
        "Secure Remote Access  ·  Support  ·  Manage  ·  Collaborate",
        0xc5_cb_d8,
    );

    draw_premium_workflows(canvas, presentation, layout, p);

    // 5. Seven Capability Action Tiles
    let tiles = [
        ("Remote Control", "Unavailable"),
        ("File Transfer", "Unavailable"),
        ("Multi-Monitor", "Unavailable"),
        ("Audio & Voice", "Unavailable"),
        ("Clipboard Sync", "Unavailable"),
        ("Session Record", "Unavailable"),
        ("Unattended Access", "Unavailable"),
    ];
    for (i, (title, subtitle)) in tiles.iter().enumerate() {
        let rect = layout.feature_tile_rect(i);
        // A feature tile is a capability description, not proof of runtime access.
        let is_active = false;
        canvas.rounded_panel(
            rect.x,
            rect.y,
            rect.width,
            rect.height,
            8,
            0x14_17_24,
            if is_active { 0xed_18_3b } else { 0x25_29_3b },
        );
        if is_active {
            canvas.fill_rect(
                rect.x + 1,
                rect.y + 1,
                rect.width.saturating_sub(2),
                2,
                0xed_18_3b,
            );
        }
        let icon_x = rect.x + rect.width / 2 - 22;
        let icon_y = rect.y + 2;
        let icon_col = if is_active || i == 0 {
            0xff_30_55
        } else {
            0xa0_ab_bc
        };
        draw_enlarged_icon(
            canvas,
            icon_x,
            icon_y,
            icon_col,
            match i {
                0 => PremiumIcon::RemoteControl,
                1 => PremiumIcon::Files,
                2 => PremiumIcon::Displays,
                3 => PremiumIcon::Audio,
                4 => PremiumIcon::Clipboard,
                5 => PremiumIcon::Record,
                _ => PremiumIcon::Infinity,
            },
            42,
            |glyph, gx, gy, color| match i {
                0 => draw_monitor_icon(glyph, gx, gy, 14, 10, color),
                1 => draw_folder_icon(glyph, gx, gy, color),
                2 => draw_dual_monitors_icon(glyph, gx, gy, color),
                3 => draw_waveform_icon(glyph, gx, gy, color),
                4 => draw_clipboard_icon(glyph, gx, gy, color),
                5 => draw_record_icon(glyph, gx, gy, color),
                _ => draw_infinity_icon(glyph, gx, gy, color),
            },
        );
        canvas.text_centered(
            rect.x + 4,
            rect.y + 44,
            rect.width.saturating_sub(8),
            title,
            1,
            if is_active { p.foreground } else { 0xd5_db_e6 },
        );
        canvas.text_centered(
            rect.x + 4,
            rect.y + 64,
            rect.width.saturating_sub(8),
            subtitle,
            1,
            0x85_8f_a1,
        );
    }

    // 6. Lower Cards: My Devices and Recent Sessions
    let devices = layout.devices;
    let sessions = layout.sessions;
    premium_panel(canvas, devices, p, false);
    premium_panel(canvas, sessions, p, false);

    // My Devices: matching the owner-locked enterprise visual master
    draw_reference_icon(
        canvas,
        PremiumIcon::Share,
        (devices.x + 16, devices.y + 8, 30, 30),
        p.accent,
    );
    canvas.text(devices.x + 60, devices.y + 6, "My Devices", 2, p.foreground);
    canvas.text_right(
        devices.x + devices.width.saturating_sub(20),
        devices.y + 10,
        "View All →",
        1,
        0x5d_68_7d,
    );
    let real_device_rows = presentation
        .controls
        .iter()
        .filter(|entry| matches!(entry.action, crate::DesktopAction::ConnectDevice(_, _)))
        .take(3);
    let mut count = 0_usize;
    for (index, entry) in real_device_rows.enumerate() {
        count += 1;
        let y = devices.y + 54 + index * 56;
        draw_monitor_icon(canvas, devices.x + 20, y + 4, 14, 10, 0x8a_96_aa);
        let name = entry.label.split(" — ").next().unwrap_or("Device");
        canvas.text_clipped(
            devices.x + 44,
            y,
            name,
            1,
            devices.width.saturating_sub(64),
            p.foreground,
        );
        canvas.text(
            devices.x + 44,
            y + 20,
            "Authentication not verified",
            1,
            0x8a_96_aa,
        );
    }
    if count == 0 {
        canvas.text(
            devices.x + 28,
            devices.y + 90,
            "No verified device entries to display",
            1,
            0x8a_96_aa,
        );
    }

    // Recent Sessions: matching the owner-locked enterprise visual master
    draw_reference_icon(
        canvas,
        PremiumIcon::Clock,
        (sessions.x + 16, sessions.y + 7, 30, 30),
        p.accent,
    );
    canvas.text(
        sessions.x + 52,
        sessions.y + 6,
        "Recent Sessions",
        2,
        p.foreground,
    );
    canvas.text_right(
        sessions.x + sessions.width.saturating_sub(20),
        sessions.y + 10,
        "View All →",
        1,
        0x5d_68_7d,
    );
    // Session history is unavailable until a trusted session store exists.
    canvas.text(
        sessions.x + 28,
        sessions.y + 90,
        "No verified session history",
        1,
        0x8a_96_aa,
    );

    // 7. Right Column: License, System Status, Quick Actions
    let license = layout.license;
    let health = layout.health;
    let quick = layout.quick_actions;
    for rect in [license, health, quick] {
        premium_panel(canvas, rect, p, false);
    }

    // Heading, entitlement badge and subtitle have independent line boxes.
    draw_reference_icon(
        canvas,
        PremiumIcon::License,
        (license.x + 15, license.y + 14, 30, 34),
        0xf5_a6_23,
    );
    let badge_width = Canvas::text_width("Unverified", 1) + 20;
    let badge_x = license.x + license.width - 16 - badge_width;
    canvas.text_clipped(
        license.x + 58,
        license.y + 18,
        "Enterprise License",
        2,
        badge_x.saturating_sub(license.x + 66),
        p.foreground,
    );
    canvas.rounded_panel(
        badge_x,
        license.y + 18,
        badge_width,
        22,
        5,
        0x17_1b_29,
        0x3d_45_57,
    );
    canvas.text_centered(
        badge_x,
        license.y + 20,
        badge_width,
        "Unverified",
        1,
        0xa0_ae_c0,
    );
    canvas.text_clipped(
        license.x + 58,
        license.y + 47,
        "No verified Licensing Hub entitlement",
        1,
        license.width.saturating_sub(70),
        0x8a_96_aa,
    );
    canvas.text(license.x + 18, license.y + 83, "Seats", 1, p.foreground);
    canvas.text_right(
        license.x + license.width - 18,
        license.y + 83,
        "Not verified",
        1,
        0xd0_d7_e5,
    );
    canvas.rounded_panel(
        license.x + 18,
        license.y + 107,
        license.width - 36,
        8,
        4,
        0x1b_20_2d,
        0x1b_20_2d,
    );
    canvas.text(
        license.x + 18,
        license.y + 132,
        "Valid until",
        1,
        p.foreground,
    );
    canvas.text_right(
        license.x + license.width - 18,
        license.y + 132,
        "Not verified",
        1,
        0xd0_d7_e5,
    );
    canvas.rounded_panel(
        license.x + 18,
        license.y + 160,
        license.width - 36,
        35,
        6,
        0x16_20_30,
        0x32_42_5e,
    );
    canvas.text_clipped(
        license.x + license.width / 2 - 55,
        license.y + 172,
        "Manage License →",
        1,
        license.width.saturating_sub(36),
        0xcb_d5_e6,
    );

    // System Status Card
    draw_reference_icon(
        canvas,
        PremiumIcon::Heartbeat,
        (health.x + 15, health.y + 16, 28, 28),
        p.accent,
    );
    canvas.text(
        health.x + 58,
        health.y + 10,
        "System Status",
        2,
        p.foreground,
    );
    canvas.rounded_panel(
        health.x + health.width.saturating_sub(116),
        health.y + 18,
        102,
        22,
        5,
        0x17_1b_29,
        0x3d_45_57,
    );
    canvas.text(
        health.x + health.width.saturating_sub(108),
        health.y + 21,
        "Unverified",
        1,
        0xa0_ae_c0,
    );
    let status_items = [
        ("OmniDesk Service", "Unverified", 0x8a_96_aa),
        ("Relay Network", "Not checked", 0x8a_96_aa),
        ("E2E Encryption", "No session", 0x8a_96_aa),
        ("NAT Traversal (P2P)", "Not checked", 0x8a_96_aa),
    ];
    for (index, (label, value, val_color)) in status_items.iter().enumerate() {
        let y = health.y + 60 + index * 31;
        let badge_width = 102;
        let badge_x = health.x + health.width - 14 - badge_width;
        canvas.dot(health.x + 34, y + 10, 3, *val_color);
        canvas.text_clipped(
            health.x + 51,
            y + 1,
            label,
            1,
            badge_x.saturating_sub(health.x + 61),
            0xc9_cf_dc,
        );
        canvas.rounded_panel(badge_x, y, badge_width, 22, 6, 0x17_1b_29, 0x34_36_47);
        canvas.text_centered(badge_x, y + 2, badge_width, value, 1, *val_color);
    }

    // Quick Actions
    draw_reference_icon(
        canvas,
        PremiumIcon::Lightning,
        (quick.x + 14, quick.y + 12, 28, 30),
        0xf7_19_3b,
    );
    canvas.text(quick.x + 58, quick.y + 12, "Quick Actions", 2, p.foreground);
    let quick_actions = [
        "New Session",
        "Wake on LAN",
        "Remote CMD",
        "Send File",
        "Get Logs",
        "Invite User",
    ];
    for (i, action) in quick_actions.iter().enumerate() {
        let rect = layout.quick_action_button(i);
        let (x, y, cell_w) = (rect.x, rect.y, rect.width);
        canvas.rounded_panel(x, y, cell_w, rect.height, 10, 0x18_1c_2b, 0x2e_38_4e);
        // Only New Session and Send File have real non-network navigation
        // handlers. Inert power/command/log/invite tiles must look disabled.
        let supported = matches!(i, 0 | 3);
        let icon_x = x + cell_w / 2 - 22;
        let icon_y = y + 6;
        let tint = if supported { 0xf7_19_3b } else { 0x72_7a_89 };
        draw_enlarged_icon(
            canvas,
            icon_x,
            icon_y,
            tint,
            match i {
                0 => PremiumIcon::Monitor,
                1 => PremiumIcon::Power,
                2 => PremiumIcon::Terminal,
                3 => PremiumIcon::Upload,
                4 => PremiumIcon::Document,
                _ => PremiumIcon::Invite,
            },
            40,
            |glyph, gx, gy, color| match i {
                0 => draw_monitor_icon(glyph, gx, gy, 14, 10, color),
                1 => draw_power_icon(glyph, gx, gy, color),
                2 => draw_terminal_icon(glyph, gx, gy, color),
                3 => draw_upload_icon(glyph, gx, gy, color),
                4 => draw_document_icon(glyph, gx, gy, color),
                _ => draw_user_plus_icon(glyph, gx, gy, color),
            },
        );
        canvas.text_centered(
            x + 4,
            y + 44,
            cell_w.saturating_sub(8),
            action,
            1,
            if supported { p.foreground } else { 0x7f_88_99 },
        );
        if !supported {
            canvas.text_centered(
                x + 4,
                y + 63,
                cell_w.saturating_sub(8),
                "Unavailable",
                1,
                0x8a_96_aa,
            );
        }
    }

    // 8. Bottom Status Bar
    let footer = layout.footer;
    canvas.fill_rect(footer.x, footer.y, footer.width, footer.height, 0x0009_0d16);
    canvas.h_line(footer.x, footer.y, footer.width, 0x22_27_38);

    canvas.dot(footer.x + 23, footer.y + 23, 4, 0x8a_96_aa);
    canvas.text(
        footer.x + 36,
        footer.y + 17,
        "Relay: not authenticated",
        1,
        0xd0_d7_e5,
    );
    draw_reference_icon(
        canvas,
        PremiumIcon::Lock,
        (footer.x + 322, footer.y + 13, 22, 24),
        0xd0_d7_e5,
    );
    canvas.text(
        footer.x + 345,
        footer.y + 17,
        "Encryption: no active session",
        1,
        0xd0_d7_e5,
    );
    draw_reference_icon(
        canvas,
        PremiumIcon::Shield,
        (footer.x + 596, footer.y + 13, 24, 24),
        0xd0_d7_e5,
    );
    canvas.text(
        footer.x + 620,
        footer.y + 17,
        "Peer authorization required",
        1,
        0xd0_d7_e5,
    );
    canvas.text(footer.x + 825, footer.y + 17, "Latency: --", 1, 0x8a_96_aa);

    canvas.rounded_panel(
        footer.x + footer.width.saturating_sub(210),
        footer.y + 9,
        195,
        28,
        6,
        0x17_1b_29,
        0x3d_45_57,
    );
    canvas.dot(
        footer.x + footer.width.saturating_sub(195),
        footer.y + 23,
        4,
        0x8a_96_aa,
    );
    canvas.text(
        footer.x + footer.width.saturating_sub(182),
        footer.y + 17,
        "Services not verified",
        1,
        0x8a_96_aa,
    );
}
fn draw_locked_dashboard(
    canvas: &mut Canvas<'_>,
    presentation: &PresentationModel,
    layout: &LockedDashboardLayout,
    p: Palette,
) {
    draw_locked_header(canvas, presentation, layout, p);
    for rect in [
        layout.navigation,
        layout.devices,
        layout.viewer,
        layout.inspector,
    ] {
        locked_frame(canvas, rect.x, rect.y, rect.width, rect.height, p);
    }
    draw_locked_navigation(canvas, presentation, layout, p);
    draw_locked_devices(canvas, presentation, layout, p);
    draw_locked_remote_view(canvas, presentation, layout, p);
    draw_locked_session_tiles(canvas, presentation, layout, p);
    draw_locked_inspector(canvas, layout, p);
}

/// Draws the current truthful product-shell presentation into an RGB software buffer.
///
/// The renderer is deliberately static/event-driven: it draws only the state supplied by
/// `PresentationModel` and never invents devices, sessions, or online state.
pub fn render_shell(
    pixels: &mut [u32],
    width: usize,
    height: usize,
    presentation: &PresentationModel,
) {
    if width == 0 || height == 0 || pixels.len() < width.saturating_mul(height) {
        return;
    }

    // Render the authentic 1672x941 owner-locked V7 onto a canonical
    // offscreen surface, then aspect-fit it into normal/high-DPI windows.
    // Source text/interactive controls remain native. A letterbox never
    // invents an online device, entitlement or remote authentication.

    if let Some(fit) = crate::layout::PremiumViewportFit::for_window(width, height) {
        const ART_W: usize = crate::layout::V7_ART_WIDTH;
        const ART_H: usize = crate::layout::V7_ART_HEIGHT;
        let mut source = vec![0_u32; ART_W * ART_H];
        render_shell(&mut source, ART_W, ART_H, presentation);
        let background = packed_rgb(presentation.visual.background_rgb);
        pixels[..width * height].fill(background);
        for dest_y in 0..fit.height {
            let source_y = dest_y.saturating_mul(ART_H) / fit.height;
            let dest_row = (fit.y + dest_y) * width + fit.x;
            let source_row = source_y * ART_W;
            for dest_x in 0..fit.width {
                let source_x = dest_x.saturating_mul(ART_W) / fit.width;
                pixels[dest_row + dest_x] = source[source_row + source_x];
            }
        }
        return;
    }

    let palette = palette_for(presentation.visual);

    pixels[..width * height].fill(palette.background);
    let Some(layout) = ShellLayout::for_window(width, height) else {
        return;
    };

    let mut canvas = Canvas {
        pixels,
        width,
        height,
    };
    if let Some(premium) = crate::PremiumDashboardLayout::for_window(width, height) {
        draw_premium_dashboard(&mut canvas, presentation, &premium, palette);
        // Pixel-perfect static owner chrome over genuine, live-only
        // native controls. Every demonstrative value is masked out.
        draw_approved_v7_static_chrome(&mut canvas, presentation);
        draw_premium_view_feedback(&mut canvas, presentation, &premium, palette);
        return;
    }
    if let Some(locked) = LockedDashboardLayout::for_window(width, height) {
        draw_locked_dashboard(&mut canvas, presentation, &locked, palette);
        return;
    }
    draw_top_bar(&mut canvas, presentation, &layout, palette);
    draw_content_header(&mut canvas, presentation, &layout, palette);
    draw_quick_connect(&mut canvas, presentation, &layout, palette);
    draw_controls(&mut canvas, presentation, &layout, palette);
    draw_panel(&mut canvas, presentation, &layout, palette);
    draw_footer(&mut canvas, presentation, &layout, palette);
}

#[cfg(test)]
mod tests {
    use omnidesk_core::product_shell::ProductShell;

    use super::*;
    use crate::{VisualSystem, presentation_for};

    #[test]
    fn decorative_art_edges_are_feathered_without_mutating_inner_art() {
        let mut rgba = vec![255_u8; 4 * 4 * 4];
        feather_decorative_edges(&mut rgba, 4, 4, 1, 1, 1, 1);
        assert_eq!(rgba[3], 0);
        assert_eq!(rgba[(3 * 4 + 3) * 4 + 3], 0);
        assert_eq!(rgba[23], 255);
    }

    #[test]
    fn locked_design_preserves_lowercase_typography() {
        let mut lower_pixels = vec![0_u32; 16 * 12];
        let mut upper_pixels = vec![0_u32; 16 * 12];
        Canvas {
            pixels: &mut lower_pixels,
            width: 16,
            height: 12,
        }
        .text(0, 0, "a", 1, 0x00_ff_ff);
        Canvas {
            pixels: &mut upper_pixels,
            width: 16,
            height: 12,
        }
        .text(0, 0, "A", 1, 0x00_ff_ff);
        assert_ne!(
            lower_pixels, upper_pixels,
            "lowercase navigation must remain lowercase"
        );
    }

    #[test]
    fn reference_typography_fits_its_reserved_columns() {
        let layout = crate::PremiumDashboardLayout::for_window(1672, 941).unwrap();
        for (rect, heading, description) in [
            (
                layout.share,
                "This Device (Share Access)",
                "Allow others to securely connect to this device.",
            ),
            (
                layout.connect,
                "Connect to Remote Device",
                "Access and control a remote device securely.",
            ),
        ] {
            assert!(Canvas::text_width(heading, 2) <= rect.width - 94);
            assert!(Canvas::text_width(description, 1) <= rect.width - 94);
        }
        let badge = Canvas::text_width("Unverified", 1) + 20;
        assert!(Canvas::text_width("Enterprise License", 2) + badge + 82 <= layout.license.width);
        assert!(Canvas::text_width("KMJ-571-752-800", 6) <= layout.local_id_input().width - 74);
        assert!(Canvas::text_width("Peer authorization required", 1) < 205);
        for label in [
            "OmniDesk Service",
            "Relay Network",
            "E2E Encryption",
            "NAT Traversal (P2P)",
        ] {
            assert!(Canvas::text_width(label, 1) < layout.health.width - 177);
        }
    }

    #[test]
    fn workflow_headers_have_clear_ink_gap_before_subtitle() {
        let (width, height) = (1672, 941);
        let presentation = presentation_for(&ProductShell::new());
        let layout = crate::PremiumDashboardLayout::for_window(width, height).unwrap();
        let mut pixels = vec![0_u32; width * height];
        render_shell(&mut pixels, width, height, &presentation);
        for card in [layout.share, layout.connect] {
            for y in card.y + 33..card.y + 36 {
                for x in card.x + 74..card.x + card.width - 20 {
                    let value = pixels[y * width + x];
                    assert!(
                        (value & 255) < 150 || ((value >> 8) & 255) < 150,
                        "heading/subtitle collide at {x},{y}"
                    );
                }
            }
        }
    }

    #[test]
    fn static_chrome_cannot_overwrite_native_availability_or_version() {
        for (x, y) in [
            (50, 900),
            (360, 590),
            (1200, 615),
            (1450, 660),
            (280, 249),
            (280, 649),
        ] {
            assert!(
                !approved_v7_skin_allow(x, y),
                "native state overwritten at {x},{y}"
            );
        }
    }

    #[test]
    fn gradient_panel_preserves_rounded_outside_pixels() {
        let mut pixels = vec![0x0012_3456; 80 * 60];
        let mut canvas = Canvas {
            pixels: &mut pixels,
            width: 80,
            height: 60,
        };
        canvas.rounded_gradient_panel(10, 10, 60, 40, 0x0020_2030, 0x0010_1020, 0x0050_5060);
        assert_eq!(pixels[10 * 80 + 10], 0x0012_3456);
        assert_eq!(pixels[49 * 80 + 69], 0x0012_3456);
        assert_ne!(pixels[10 * 80 + 40], 0x0012_3456);
        assert_ne!(pixels[30 * 80 + 40], 0x0012_3456);
    }

    #[test]
    fn premium_dashboard_never_fabricates_the_owners_demo_runtime_values() {
        let source = include_str!("render.rs");
        let premium = source
            .split_once("fn draw_premium_workflows(")
            .and_then(|(_, remaining)| remaining.split_once("fn draw_locked_dashboard("))
            .map(|(body, _)| body)
            .expect("premium renderer source region");
        for demo_value in [
            "250 / 1,000",
            "Dec 31, 2026",
            "My Devices (12)",
            "CLIENT-AV-01",
            "KMJ-ELITE-SERVER",
            "All Healthy",
            "All Services Operational",
            "42 ms",
            "Connected to KMJ Cloud Relay (Asia)",
            "Always available",
            r#""Completed""#,
        ] {
            assert!(
                !premium.contains(demo_value),
                "demo status or device history must never be drawn: {demo_value}"
            );
        }
        assert!(premium.contains("No verified session history"));
        assert!(premium.contains("No verified Licensing Hub entitlement"));
        assert!(premium.contains("Connect Securely"));
    }

    #[test]
    fn approved_static_chrome_excludes_all_demo_values() {
        let art = approved_v7_static_chrome().expect("owner approved PNG must decode");
        assert_eq!((art.width, art.height), (1672, 941));
        for (x, y) in [
            (360, 357),  // demo local device ID
            (361, 428),  // demo session password
            (937, 357),  // remote device input
            (939, 427),  // remote password input
            (1030, 483), // active remote CTA label
            (380, 713),  // demo device list
            (1002, 713), // demo session history
            (1554, 130), // false Active entitlement
            (1557, 189), // fake seat count
            (1551, 244), // fake expiry
            (1565, 393), // false service health
            (1553, 482), // false peer-to-peer readiness
            (330, 890),  // false connected relay
            (1495, 891), // false all-operational claim
        ] {
            assert!(
                !approved_v7_skin_allow(x, y),
                "demo status/data pixel must never be copied at ({x}, {y})"
            );
        }
        assert!(approved_v7_skin_allow(42, 30));
        assert!(approved_v7_skin_allow(932, 127));
        assert!(!approved_v7_skin_allow(55, 803));
        assert!(!approved_v7_skin_allow(1629, 130));
        assert!(!approved_v7_skin_allow(1629, 390));
        assert!(!approved_v7_skin_allow(1629, 902));
    }

    #[test]
    fn scaled_premium_v7_reuses_exact_native_artboard_pixels() {
        use omnidesk_core::product_shell::NavTab;
        const ART_W: usize = crate::layout::V7_ART_WIDTH;
        const ART_H: usize = crate::layout::V7_ART_HEIGHT;
        for tab in [
            NavTab::Devices,
            NavTab::Settings,
            NavTab::FileTransfer,
            NavTab::Security,
            NavTab::Connections,
        ] {
            let mut shell = ProductShell::new();
            shell.set_nav_tab(tab);
            let presentation = presentation_for(&shell);
            let mut original = vec![0_u32; ART_W * ART_H];
            render_shell(&mut original, ART_W, ART_H, &presentation);
            for (width, height) in [(1440, 900), (1420, 850), (1280, 800)] {
                let fit = crate::layout::PremiumViewportFit::for_window(width, height).unwrap();
                let mut scaled = vec![0_u32; width * height];
                render_shell(&mut scaled, width, height, &presentation);
                assert_eq!(scaled[0], packed_rgb(presentation.visual.background_rgb));
                for y in (fit.y..fit.y + fit.height).step_by(23) {
                    for x in (fit.x..fit.x + fit.width).step_by(23) {
                        let (sx, sy) = fit.artboard_point(x, y).unwrap();
                        assert_eq!(
                            scaled[y * width + x],
                            original[sy * ART_W + sx],
                            "render scaling drift on {tab:?} at {width}x{height}, {x},{y}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn renderer_uses_locked_black_red_visual_tokens() {
        let shell = ProductShell::new();
        let presentation = presentation_for(&shell);
        let mut pixels = vec![0_u32; 1200 * 800];

        render_shell(&mut pixels, 1200, 800, &presentation);

        let visual = VisualSystem::kmj_black_red();
        let background = packed_rgb(visual.background_rgb);
        let surface = packed_rgb(visual.surface_rgb);
        let foreground = packed_rgb(visual.foreground_rgb);
        let accent = packed_rgb(visual.accent_rgb);
        let muted = packed_rgb(visual.muted_rgb);
        let border = packed_rgb(visual.border_rgb);

        for color in [background, surface, foreground, accent, muted, border] {
            assert!(pixels.contains(&color), "colour {color:#010x} never drawn");
        }
    }

    #[test]
    fn quick_connect_identity_caption_stays_in_its_own_column() {
        // Quick-connect belongs to the compact fallback. At >=1180px the
        // locked four-column dashboard intentionally replaces this view.
        let width = 960;
        let height = 800;
        let shell = ProductShell::new();
        let presentation = presentation_for(&shell);
        let mut pixels = vec![0_u32; width * height];
        render_shell(&mut pixels, width, height, &presentation);
        let layout = ShellLayout::for_window(width, height).expect("compact layout");
        assert!(LockedDashboardLayout::for_window(width, height).is_none());
        assert!(layout.content_width >= 560);
        let split_x = layout.content_x + layout.content_width / 2;
        let caption_y = layout.top_bar_height + 76 + 18 + 54;
        let text_color = packed_rgb(presentation.visual.muted_rgb);
        // Only the identity caption occupies this band: the remote input
        // above it and connect CTA below it must remain visually independent.
        for y in caption_y..caption_y + 8 {
            for x in split_x..layout.content_x + layout.content_width {
                assert_ne!(
                    pixels[y * width + x],
                    text_color,
                    "identity caption crosses into remote device field at ({x},{y})"
                );
            }
        }
    }

    #[test]
    fn locked_empty_directory_is_not_covered_by_a_disabled_placeholder_row() {
        let model = presentation_for(&ProductShell::new());
        let width = 1419;
        let height = 611;
        let layout = LockedDashboardLayout::for_window(width, height).unwrap();
        let mut pixels = vec![0_u32; width * height];
        render_shell(&mut pixels, width, height, &model);

        // The placeholder must not paint a dark row behind the empty-state
        // prompt. A genuine peer row begins at the same y-position.
        let x = layout.devices.x + 9;
        let y = layout.device_row(0).y + 20;
        assert_eq!(
            pixels[y * width + x],
            packed_rgb(model.visual.surface_rgb),
            "the fake placeholder row obscured the truthful empty-state text"
        );
    }

    #[test]
    fn renderer_is_safe_for_zero_or_short_buffers() {
        let shell = ProductShell::new();
        let presentation = presentation_for(&shell);
        let mut pixels = vec![7_u32; 4];

        render_shell(&mut pixels, 0, 0, &presentation);
        assert_eq!(pixels, vec![7_u32; 4]);

        render_shell(&mut pixels, 100, 100, &presentation);
        assert_eq!(pixels, vec![7_u32; 4]);
    }

    #[test]
    fn every_window_size_renders_without_panicking() {
        let shell = ProductShell::new();
        let presentation = presentation_for(&shell);
        for (width, height) in [
            (0, 0),
            (1, 1),
            (320, 240),
            (360, 220),
            (700, 800),
            (1200, 800),
            (1920, 1080),
            (2560, 1440),
        ] {
            let mut pixels = vec![0_u32; width * height];
            render_shell(&mut pixels, width, height, &presentation);
        }
    }

    #[test]
    fn a_window_too_small_to_lay_out_is_left_blank_rather_than_corrupted() {
        let shell = ProductShell::new();
        let presentation = presentation_for(&shell);
        let mut pixels = vec![0_u32; 300 * 200];
        render_shell(&mut pixels, 300, 200, &presentation);
        // Only the background fill should be present -- no partial chrome.
        let background = packed_rgb(presentation.visual.background_rgb);
        assert!(pixels.iter().all(|pixel| *pixel == background));
    }

    #[test]
    fn a_long_device_label_is_truncated_rather_than_drawn_over_its_neighbour() {
        let mut presentation = presentation_for(&ProductShell::new());
        presentation.controls = vec![crate::ShellControl {
            label: "A-very-long-device-name-that-cannot-possibly-fit-in-the-column".to_owned(),
            action: crate::DesktopAction::FocusDevices,
            keyboard_key: '1',
            role: crate::AccessibleRole::Button,
            enabled: true,
        }];
        let mut pixels = vec![0_u32; 960 * 800];
        render_shell(&mut pixels, 960, 800, &presentation);

        // The panel starts at panel_x; nothing of the row may land there.
        let Some(layout) = ShellLayout::for_window(960, 800) else {
            panic!("layout should resolve at 960x800");
        };
        let Some(rect) = crate::control_rects_for(&presentation, 960, 800)
            .first()
            .copied()
        else {
            panic!("expected a control rect");
        };
        let row_y = rect.y;
        for y in row_y..row_y + rect.height {
            for x in layout.panel_x..layout.panel_x + layout.panel_width {
                let pixel = pixels[y * 960 + x];
                assert_ne!(
                    pixel,
                    packed_rgb(presentation.visual.foreground_rgb),
                    "label overflowed into the panel at ({x},{y})"
                );
            }
        }
    }
}
