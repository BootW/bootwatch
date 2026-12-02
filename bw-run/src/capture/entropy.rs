use image::{DynamicImage, GenericImageView};
use sha2::{Digest, Sha256};

pub const MAX_DOMINANT_COLOR_RATIO: f64 = 0.95;
pub const MIN_ENTROPY_BITS: f64 = 1.2;

#[derive(Debug, Clone)]
pub struct FrameAnalysis {
    pub width: u32,
    pub height: u32,
    pub sha256: String,
    pub entropy: f64,
    pub dominant_color_ratio: f64,
    pub blank_flagged: bool,
}

/// Computes a 64-bin luminance + quantized RGB histogram for blank/solid-frame detection.
/// Flags `blank_flagged = true` when `dominant_color_ratio > 0.95 || entropy < 1.2`.
pub fn analyze_image_bytes(raw_encoded: &[u8]) -> Result<FrameAnalysis, String> {
    let img = image::load_from_memory(raw_encoded)
        .map_err(|e| format!("Failed to decode frame image: {}", e))?;
    let mut analysis = analyze_dynamic_image(&img);
    let mut hasher = Sha256::new();
    hasher.update(raw_encoded);
    analysis.sha256 = hex::encode(hasher.finalize());
    Ok(analysis)
}

pub fn analyze_dynamic_image(img: &DynamicImage) -> FrameAnalysis {
    let (width, height) = img.dimensions();
    let rgb = img.to_rgb8();
    let total_pixels = (width as usize).saturating_mul(height as usize).max(1);

    let mut luma_bins = [0usize; 64];
    let mut rgb_bins = [0usize; 64]; // 2 bits per channel (4x4x4 = 64 quantized RGB buckets)

    for px in rgb.pixels() {
        let r = px[0] as f64;
        let g = px[1] as f64;
        let b = px[2] as f64;
        let luma = (0.299 * r + 0.587 * g + 0.114 * b).clamp(0.0, 255.0) as usize;
        luma_bins[(luma >> 2).min(63)] += 1;

        let qr = (px[0] >> 6) as usize;
        let qg = (px[1] >> 6) as usize;
        let qb = (px[2] >> 6) as usize;
        rgb_bins[(qr << 4) | (qg << 2) | qb] += 1;
    }

    let mut entropy = 0.0f64;
    for &count in &luma_bins {
        if count > 0 {
            let p = count as f64 / total_pixels as f64;
            entropy -= p * p.log2();
        }
    }

    let max_rgb = rgb_bins.into_iter().max().unwrap_or(0);
    let dominant_color_ratio = max_rgb as f64 / total_pixels as f64;
    let blank_flagged =
        dominant_color_ratio > MAX_DOMINANT_COLOR_RATIO || entropy < MIN_ENTROPY_BITS;

    let mut hasher = Sha256::new();
    hasher.update(rgb.as_raw());
    let sha256 = hex::encode(hasher.finalize());

    FrameAnalysis {
        width,
        height,
        sha256,
        entropy: (entropy * 1000.0).round() / 1000.0,
        dominant_color_ratio: (dominant_color_ratio * 10000.0).round() / 10000.0,
        blank_flagged,
    }
}

/// Resizes down to max 1280px wide and encodes as metadata-free WebP bytes.
pub fn encode_stripped_webp_1280(img: &DynamicImage) -> Result<Vec<u8>, String> {
    let resized = if img.width() > 1280 || img.height() > 1280 {
        img.resize(1280, 1280, image::imageops::FilterType::Triangle)
    } else {
        img.clone()
    };
    let mut buf = std::io::Cursor::new(Vec::new());
    resized
        .write_to(&mut buf, image::ImageFormat::WebP)
        .map_err(|e| format!("Failed to encode WebP: {}", e))?;
    Ok(buf.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{ImageBuffer, Rgb};

    fn make_solid_png(r: u8, g: u8, b: u8) -> Vec<u8> {
        let img = ImageBuffer::from_pixel(160, 90, Rgb([r, g, b]));
        let mut out = std::io::Cursor::new(Vec::new());
        DynamicImage::ImageRgb8(img)
            .write_to(&mut out, image::ImageFormat::Png)
            .unwrap();
        out.into_inner()
    }

    fn make_textured_png() -> Vec<u8> {
        let mut x: u32 = 1337;
        let img = ImageBuffer::from_fn(240, 135, |px, py| {
            x = x.wrapping_mul(1103515245).wrapping_add(12345);
            let r = ((px * 255 / 240) ^ (x & 0x3f)) as u8;
            let g = ((py * 255 / 135) ^ ((x >> 8) & 0x3f)) as u8;
            let b = (((px ^ py) & 0xff) ^ ((x >> 16) & 0x3f)) as u8;
            Rgb([r, g, b])
        });
        let mut out = std::io::Cursor::new(Vec::new());
        DynamicImage::ImageRgb8(img)
            .write_to(&mut out, image::ImageFormat::Png)
            .unwrap();
        out.into_inner()
    }

    #[test]
    fn flags_solid_black_and_solid_green_pngs_as_blank() {
        let black = analyze_image_bytes(&make_solid_png(0, 0, 0)).unwrap();
        assert!(black.blank_flagged);
        assert!(black.dominant_color_ratio > 0.99);
        assert!(black.entropy < 0.01);

        let green = analyze_image_bytes(&make_solid_png(0, 255, 0)).unwrap();
        assert!(green.blank_flagged);
        assert!(green.dominant_color_ratio > 0.99);
    }

    #[test]
    fn passes_textured_frame_and_encodes_stripped_webp() {
        let raw = make_textured_png();
        let analysis = analyze_image_bytes(&raw).unwrap();
        assert!(!analysis.blank_flagged);
        assert!(analysis.entropy > 3.0);
        assert!(analysis.dominant_color_ratio < 0.5);
        assert_eq!(analysis.sha256.len(), 64);

        let img = image::load_from_memory(&raw).unwrap();
        let webp = encode_stripped_webp_1280(&img).unwrap();
        assert!(webp.len() > 32);
        assert_eq!(&webp[0..4], b"RIFF");
    }
}
