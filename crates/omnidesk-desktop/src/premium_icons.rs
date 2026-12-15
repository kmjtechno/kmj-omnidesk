//! V7 icon contours: analytic vector strokes for red glyphs; approved artwork coverage for other glyphs.
//! No reference labels, credentials, statuses or interactive pixels are imported.
use image::{GrayImage, Luma, Rgba, RgbaImage, imageops::FilterType};
use std::sync::OnceLock;

#[derive(Clone, Copy)]
#[repr(usize)]
pub enum Icon {
    Home,
    Monitor,
    Devices,
    Sessions,
    Folder,
    MultiMonitor,
    Collaboration,
    Shield,
    Users,
    Key,
    Chart,
    Gear,
    RemoteControl,
    Files,
    Displays,
    Audio,
    Clipboard,
    Record,
    Infinity,
    Power,
    Terminal,
    Upload,
    Document,
    Invite,
    Share,
    Link,
    Eye,
    Refresh,
    Copy,
    License,
    Heartbeat,
    Clock,
    Lightning,
    Lock,
}

// Tight icon-only source rectangles in the SHA-pinned 1672x941 master.
// The boolean selects colored stroke extraction for the red/gold glyphs.
const RECTS: [(u32, u32, u32, u32, bool); 34] = [
    (40, 118, 34, 32, false),
    (40, 172, 34, 31, false),
    (40, 221, 34, 30, false),
    (40, 270, 34, 31, false),
    (40, 319, 34, 31, false),
    (40, 367, 34, 32, false),
    (40, 415, 34, 32, false),
    (40, 464, 34, 32, false),
    (40, 513, 34, 31, false),
    (40, 561, 34, 32, false),
    (40, 609, 34, 32, false),
    (40, 658, 34, 32, false),
    (348, 555, 40, 34, true),
    (487, 550, 45, 40, false),
    (631, 550, 51, 41, false),
    (775, 550, 47, 40, false),
    (917, 549, 42, 43, false),
    (1047, 549, 46, 43, true),
    (1192, 551, 47, 39, false),
    (1458, 605, 47, 44, true),
    (1570, 607, 47, 41, false),
    (1343, 717, 47, 48, false),
    (1458, 717, 47, 48, false),
    (1569, 717, 50, 48, false),
    (302, 269, 39, 35, true),
    (823, 262, 47, 46, true),
    (679, 421, 28, 26, false),
    (720, 418, 32, 32, false),
    (729, 348, 27, 28, false),
    (1318, 116, 34, 43, true),
    (1318, 335, 40, 38, true),
    (824, 666, 30, 29, true),
    (1318, 546, 36, 37, true),
    (670, 887, 30, 31, false),
];

fn masks() -> &'static [GrayImage] {
    static MASKS: OnceLock<Vec<GrayImage>> = OnceLock::new();
    MASKS.get_or_init(|| {
        let master = image::load_from_memory(include_bytes!(
            "../../../docs/design/references/omnidesk-v7-approved-master.png"
        ))
        .expect("approved icon master must decode")
        .into_rgb8();
        assert_eq!(master.dimensions(), (1672, 941));
        RECTS
            .iter()
            .map(|&(x, y, w, h, colored)| {
                GrayImage::from_fn(w, h, |dx, dy| {
                    let [r, g, b] = master.get_pixel(x + dx, y + dy).0;
                    let white = u16::from(r.min(g).min(b).saturating_sub(55)) * 255 / 200;
                    let chroma = if colored {
                        u16::from(r.saturating_sub(g.min(b)).saturating_sub(65)) * 255 / 110
                    } else {
                        0
                    };
                    let alpha = white.max(chroma).min(255);
                    // Exclude the source's low-contrast halo/background; retain
                    // the antialiased foreground stroke rather than a blurry tile.
                    let alpha = if colored {
                        alpha.saturating_sub(65) * 255 / 190
                    } else {
                        alpha
                    };
                    Luma([u8::try_from(alpha).expect("bounded alpha")])
                })
            })
            .collect()
    })
}

type StrokeSegment = ((f32, f32), (f32, f32));

fn segment_distance(point_x: f32, point_y: f32, start: (f32, f32), end: (f32, f32)) -> f32 {
    let (dx, dy) = (end.0 - start.0, end.1 - start.1);
    let length = dx.mul_add(dx, dy * dy);
    let projection = if length > 0.0 {
        ((point_x - start.0).mul_add(dx, (point_y - start.1) * dy) / length).clamp(0.0, 1.0)
    } else {
        0.0
    };
    projection
        .mul_add(-dx, point_x - start.0)
        .hypot(projection.mul_add(-dy, point_y - start.1))
}

fn vector_stroke(icon: Icon, x: f32, y: f32) -> Option<f32> {
    let paths: &[StrokeSegment] = match icon {
        Icon::Share | Icon::RemoteControl => &[
            ((5., 5.), (27., 5.)),
            ((27., 5.), (27., 22.)),
            ((27., 22.), (5., 22.)),
            ((5., 22.), (5., 5.)),
            ((16., 22.), (16., 27.)),
            ((10., 28.), (22., 28.)),
        ],
        Icon::Heartbeat => &[
            ((2., 17.), (8., 17.)),
            ((8., 17.), (12., 7.)),
            ((12., 7.), (17., 26.)),
            ((17., 26.), (21., 12.)),
            ((21., 12.), (24., 17.)),
            ((24., 17.), (30., 17.)),
        ],
        Icon::Lightning => &[
            ((19., 3.), (7., 19.)),
            ((7., 19.), (15., 19.)),
            ((15., 19.), (12., 29.)),
            ((12., 29.), (26., 12.)),
            ((26., 12.), (18., 12.)),
            ((18., 12.), (19., 3.)),
        ],
        Icon::Clock => &[((16., 8.), (16., 16.)), ((16., 16.), (22., 20.))],
        Icon::Link => &[],
        _ => return None,
    };
    let mut distance = paths
        .iter()
        .map(|&(a, b)| segment_distance(x, y, a, b))
        .fold(f32::INFINITY, f32::min);
    if matches!(icon, Icon::Clock) {
        distance = distance.min(((x - 16.).hypot(y - 16.) - 11.).abs());
    }
    if matches!(icon, Icon::Link) {
        // Two clean interlocking capsule outlines, with no sampled glow/background.
        distance = (segment_distance(x, y, (8., 23.), (13., 18.)) - 5.)
            .abs()
            .min((segment_distance(x, y, (19., 14.), (24., 9.)) - 5.).abs())
            .min(segment_distance(x, y, (12., 20.), (20., 12.)));
    }
    Some(distance)
}

// Fixed 4x coverage sampling of analytic vector strokes. All calculations
// stay inside the bounded 32-unit icon artboard and produce 8-bit coverage.
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn vector_raster(icon: Icon, width: u32, height: u32, tint: u32) -> Option<RgbaImage> {
    vector_stroke(icon, 16., 16.)?;
    let [_, red, green, blue] = tint.to_be_bytes();
    Some(RgbaImage::from_fn(width, height, |px, py| {
        let mut hits = 0_u32;
        for sy in 0..4 {
            for sx in 0..4 {
                let sample_x = (px as f32 + (sx as f32 + 0.5) / 4.) * 32. / width as f32;
                let sample_y = (py as f32 + (sy as f32 + 0.5) / 4.) * 32. / height as f32;
                if vector_stroke(icon, sample_x, sample_y).is_some_and(|distance| distance <= 0.85)
                {
                    hits += 1;
                }
            }
        }
        Rgba([red, green, blue, (hits * 255 / 16) as u8])
    }))
}

pub fn raster(icon: Icon, width: u32, height: u32, tint: u32) -> RgbaImage {
    if let Some(vector) = vector_raster(icon, width, height, tint) {
        return vector;
    }
    let coverage =
        image::imageops::resize(&masks()[icon as usize], width, height, FilterType::Lanczos3);
    let [_, r, g, b] = tint.to_be_bytes();
    RgbaImage::from_fn(width, height, |x, y| {
        Rgba([r, g, b, coverage.get_pixel(x, y).0[0]])
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn red_icons_use_sharp_vector_strokes_without_sampled_glow() {
        for icon in [
            Icon::Share,
            Icon::RemoteControl,
            Icon::Link,
            Icon::Clock,
            Icon::Lightning,
            Icon::Heartbeat,
        ] {
            let image = raster(icon, 32, 32, 0x00f7_193b);
            assert_eq!(image.get_pixel(0, 0).0[3], 0);
            assert!(image.pixels().any(|p| p[3] > 200));
            assert!(image.pixels().any(|p| (1..255).contains(&p[3])));
            assert!(image.pixels().filter(|p| p[3] > 0).count() < 500);
        }
    }
    #[test]
    fn reference_icons_keep_smooth_transparent_edges() {
        assert_eq!(masks().len(), RECTS.len());
        for (index, mask) in masks().iter().enumerate() {
            assert!(mask.pixels().any(|p| p[0] == 0));
            assert!(
                mask.pixels().any(|p| p[0] > 128),
                "icon {index}, max {:?}",
                mask.pixels().map(|p| p[0]).max()
            );
            assert!(mask.pixels().any(|p| (1..200).contains(&p[0])));
        }
        let icon = raster(Icon::Home, 32, 32, 0x00ed_1236);
        assert_eq!(icon.dimensions(), (32, 32));
        assert!(icon.pixels().all(|p| p.0[..3] == [237, 18, 54]));
    }
}
