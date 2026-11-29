use eframe::egui::{
    self, pos2, vec2, Color32, Painter, Pos2, Shape, Stroke,
};
use std::f32::consts::TAU;

use crate::theme::{ACCENT_SOFT, ACCENT};

const AVATAR_BYTES: &[u8] = include_bytes!("../assets/mushroom_kitty.jpg");
const TEXTURE_SIZE: u32 = 256;

fn square_avatar(size: u32) -> Option<image::RgbaImage> {
    let decoded = image::load_from_memory(AVATAR_BYTES).ok()?.to_rgba8();
    let side = decoded.width().min(decoded.height());
    let x = (decoded.width() - side) / 2;
    let y = (decoded.height() - side) / 2;
    let square = image::imageops::crop_imm(&decoded, x, y, side, side).to_image();
    Some(image::imageops::resize(
        &square,
        size,
        size,
        image::imageops::FilterType::Lanczos3,
    ))
}

pub fn window_icon() -> Option<egui::IconData> {
    let image = square_avatar(256)?;
    Some(egui::IconData {
        rgba: image.into_raw(),
        width: 256,
        height: 256,
    })
}

pub struct Avatar {
    texture: egui::TextureHandle,
}

impl Avatar {
    pub fn new(ctx: &egui::Context) -> Option<Self> {
        let resized = square_avatar(TEXTURE_SIZE)?;
        let color = egui::ColorImage::from_rgba_unmultiplied(
            [TEXTURE_SIZE as usize, TEXTURE_SIZE as usize],
            resized.as_raw(),
        );
        let texture = ctx.load_texture(
            "mushroom-kitty-avatar",
            color,
            egui::TextureOptions::LINEAR,
        );
        Some(Self { texture })
    }

    pub fn paint(&self, painter: &Painter, center: Pos2, radius: f32) {
        painter.circle_filled(
            center + vec2(0.0, 3.0),
            radius + 1.5,
            Color32::from_black_alpha(85),
        );
        painter.circle_filled(
            center,
            radius + 4.0,
            crate::paint::with_alpha(ACCENT, 18),
        );

        let segments = 64usize;
        let mut mesh = egui::Mesh::default();
        mesh.texture_id = self.texture.id();
        let center_index = mesh.vertices.len() as u32;
        mesh.vertices.push(egui::epaint::Vertex {
            pos: center,
            uv: pos2(0.5, 0.5),
            color: Color32::WHITE,
        });
        for index in 0..segments {
            let angle = index as f32 / segments as f32 * TAU;
            let point = center + vec2(angle.cos(), angle.sin()) * radius;
            let uv = pos2(0.5 + 0.5 * angle.cos(), 0.5 + 0.5 * angle.sin());
            mesh.vertices.push(egui::epaint::Vertex {
                pos: point,
                uv,
                color: Color32::WHITE,
            });
        }
        for index in 0..segments {
            mesh.add_triangle(
                center_index,
                center_index + 1 + index as u32,
                center_index + 1 + ((index + 1) % segments) as u32,
            );
        }
        painter.add(Shape::mesh(mesh));

        painter.circle_stroke(
            center,
            radius + 1.2,
            Stroke::new(1.2, Color32::from_black_alpha(90)),
        );
        painter.circle_stroke(
            center,
            radius,
            Stroke::new(2.0, ACCENT_SOFT),
        );
    }
}
