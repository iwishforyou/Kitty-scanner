use eframe::egui;
use image::AnimationDecoder;
use std::io::Cursor;
use std::time::Duration;

const CAT_GIF: &[u8] = include_bytes!("../assets/cat_background.gif");

struct BgFrame {
    texture: egui::TextureHandle,
    delay: f32,
}

pub struct CatBackground {
    frames: Vec<BgFrame>,
    current: usize,
    next_switch: f64,
    ready: bool,
}

impl CatBackground {
    pub fn new(ctx: &egui::Context) -> Self {
        match Self::load(ctx) {
            Ok(frames) => Self {
                frames,
                current: 0,
                next_switch: 0.0,
                ready: false,
            },
            Err(error) => {
                eprintln!("Could not load the cat background: {error}");
                Self {
                    frames: Vec::new(),
                    current: 0,
                    next_switch: 0.0,
                    ready: false,
                }
            }
        }
    }

    fn load(ctx: &egui::Context) -> Result<Vec<BgFrame>, String> {
        let decoder = image::codecs::gif::GifDecoder::new(Cursor::new(CAT_GIF))
            .map_err(|error| error.to_string())?;
        let frames = decoder
            .into_frames()
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;

        if frames.is_empty() {
            return Err("the GIF contains no frames".to_owned());
        }

        let total = frames.len();
        let mut result = Vec::with_capacity(total / 2 + 1);
        let mut accumulated = 0.0f32;

        for (index, frame) in frames.iter().enumerate() {
            let (numerator, denominator) = frame.delay().numer_denom_ms();
            if denominator > 0 {
                accumulated += numerator as f32 / denominator as f32 / 1000.0;
            }

            if index % 2 == 0 && index + 1 != total {
                continue;
            }

            let buffer = frame.buffer();
            let size = [buffer.width() as usize, buffer.height() as usize];
            let color = egui::ColorImage::from_rgba_unmultiplied(size, buffer.as_raw());
            let texture = ctx.load_texture(
                format!("cat-background-{index}"),
                color,
                egui::TextureOptions::LINEAR,
            );

            result.push(BgFrame {
                texture,
                delay: accumulated.clamp(0.03, 0.25),
            });
            accumulated = 0.0;
        }

        Ok(result)
    }

    pub fn paint_and_animate(&mut self, ui: &egui::Ui) {
        let ctx = ui.ctx();
        let now = ctx.input(|input| input.time);

        if !self.ready {
            self.ready = true;
            if let Some(frame) = self.frames.first() {
                self.next_switch = now + frame.delay as f64;
            }
        }

        if !self.frames.is_empty() && now >= self.next_switch {
            self.current = (self.current + 1) % self.frames.len();
            self.next_switch = now + self.frames[self.current].delay as f64;
        }

        let screen = ui.max_rect();
        let painter = ui.painter();
        painter.rect_filled(screen, 0.0, egui::Color32::from_rgb(11, 9, 9));

        if let Some(frame) = self.frames.get(self.current) {
            let image_size = frame.texture.size_vec2();
            let scale = (screen.width() / image_size.x)
                .max(screen.height() / image_size.y);
            let image_rect =
                egui::Rect::from_center_size(screen.center(), image_size * scale);
            painter.image(
                frame.texture.id(),
                image_rect,
                egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                egui::Color32::WHITE,
            );
        }

        if self.frames.len() > 1 {
            let remaining = (self.next_switch - now).max(0.016);
            ctx.request_repaint_after(Duration::from_secs_f64(remaining));
        }
    }
}
