use eframe::egui::{
    pos2, vec2, Color32, Painter, Pos2, Rect, Shape, Stroke, StrokeKind, Vec2,
};
use std::f32::consts::{FRAC_PI_2, PI};

use crate::theme::{ACCENT, ACCENT_DARK, ACCENT_SOFT};

pub fn switch(painter: &Painter, center: Pos2, on_t: f32, hover: f32) {
    let box_rect = Rect::from_center_size(center, vec2(22.0, 22.0));
    let off_fill = Color32::from_rgba_unmultiplied(22, 16, 12, 165);
    let fill = lerp_color(off_fill, ACCENT, on_t);
    painter.rect_filled(box_rect, 3.0, fill);

    let border = if on_t > 0.5 {
        with_alpha(ACCENT_SOFT, 185)
    } else {
        with_alpha(
            Color32::WHITE,
            (115.0 + hover * 55.0) as u8,
        )
    };
    painter.rect_stroke(
        box_rect,
        3.0,
        Stroke::new(1.0, border),
        StrokeKind::Inside,
    );

    if on_t > 0.01 {
        let check_color = with_alpha(ACCENT_DARK, (on_t * 255.0) as u8);
        let size = 13.0;
        painter.add(Shape::line(
            vec![
                center + vec2(-size * 0.34, 0.0),
                center + vec2(-size * 0.08, size * 0.27),
                center + vec2(size * 0.38, -size * 0.3),
            ],
            Stroke::new(1.9, check_color),
        ));
    } else if hover > 0.001 {
        painter.circle_filled(
            center,
            1.7,
            with_alpha(Color32::WHITE, (hover * 95.0) as u8),
        );
    }
}

pub fn chevron(painter: &Painter, center: Pos2, open_t: f32, color: Color32) {
    let angle = open_t * FRAC_PI_2;
    let rotate = |point: Vec2| {
        vec2(
            point.x * angle.cos() - point.y * angle.sin(),
            point.x * angle.sin() + point.y * angle.cos(),
        )
    };
    let a = center + rotate(vec2(-2.2, -4.2));
    let b = center + rotate(vec2(2.2, 0.0));
    let c = center + rotate(vec2(-2.2, 4.2));
    let stroke = Stroke::new(1.6, color);
    painter.line_segment([a, b], stroke);
    painter.line_segment([b, c], stroke);
}

pub fn cat_logo(painter: &Painter, center: Pos2, radius: f32) {
    painter.circle_filled(center, radius + 9.0, with_alpha(ACCENT, 6));
    painter.circle_filled(center, radius + 5.0, with_alpha(ACCENT, 10));
    painter.circle_filled(center, radius, ACCENT);
    painter.circle_stroke(
        center,
        radius - 0.7,
        Stroke::new(1.0, with_alpha(ACCENT_SOFT, 150)),
    );
    cat_face(
        painter,
        center + vec2(0.0, radius * 0.08),
        radius * 0.7,
        ACCENT_DARK,
    );
}

pub fn spinner(painter: &Painter, center: Pos2, radius: f32, time: f32, color: Color32) {
    let start = time * 4.4;
    let segments = 18;
    let arc_span = 3.9;
    for index in 0..segments {
        let t = index as f32 / segments as f32;
        let angle_a = start + t * arc_span;
        let angle_b = start + (t + 0.8 / segments as f32) * arc_span;
        let alpha = (35.0 + t * 190.0) as u8;
        painter.line_segment(
            [
                center + vec2(angle_a.cos(), angle_a.sin()) * radius,
                center + vec2(angle_b.cos(), angle_b.sin()) * radius,
            ],
            Stroke::new(2.1, with_alpha(color, alpha)),
        );
    }
}

pub fn magnifier(painter: &Painter, center: Pos2, size: f32, color: Color32) {
    let lens_center = center + vec2(-1.6, -1.6) * (size / 16.0);
    let lens_radius = size * 0.33;
    painter.circle_stroke(lens_center, lens_radius, Stroke::new(1.8, color));
    painter.line_segment(
        [
            lens_center + vec2(1.0, 1.0) * lens_radius * 0.7,
            center + vec2(0.45, 0.45) * size,
        ],
        Stroke::new(2.4, color),
    );
}

pub fn draw_tree_elbow(
    painter: &Painter,
    rail_x: f32,
    center_y: f32,
    end_x: f32,
    color: Color32,
) {
    let radius = 6.0;
    let mut points = Vec::with_capacity(9);
    let arc_center = pos2(rail_x + radius, center_y - radius);
    for index in 0..=6 {
        let angle = PI - FRAC_PI_2 * (index as f32 / 6.0);
        points.push(arc_center + vec2(angle.cos(), angle.sin()) * radius);
    }
    points.push(pos2(end_x, center_y));
    painter.add(Shape::line(points, Stroke::new(1.15, color)));
}

pub fn hairline(painter: &Painter, left: f32, right: f32, y: f32, color: Color32) {
    painter.line_segment(
        [pos2(left, y), pos2(right, y)],
        Stroke::new(1.0, color),
    );
}

pub fn arc_points(
    center: Pos2,
    radius: f32,
    start: f32,
    end: f32,
    segments: usize,
) -> Vec<Pos2> {
    let mut points = Vec::with_capacity(segments + 1);
    for index in 0..=segments {
        let t = index as f32 / segments.max(1) as f32;
        let angle = start + (end - start) * t;
        points.push(center + vec2(angle.cos(), angle.sin()) * radius);
    }
    points
}

pub fn lerp_color(from: Color32, to: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    Color32::from_rgba_unmultiplied(
        (from.r() as f32 + (to.r() as f32 - from.r() as f32) * t) as u8,
        (from.g() as f32 + (to.g() as f32 - from.g() as f32) * t) as u8,
        (from.b() as f32 + (to.b() as f32 - from.b() as f32) * t) as u8,
        (from.a() as f32 + (to.a() as f32 - from.a() as f32) * t) as u8,
    )
}

pub fn with_alpha(color: Color32, alpha: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), alpha)
}

fn cat_face(painter: &Painter, center: Pos2, radius: f32, color: Color32) {
    let p = |x: f32, y: f32| center + vec2(x * radius, y * radius);
    let solid = |points: Vec<Pos2>| {
        painter.add(Shape::convex_polygon(points, color, Stroke::NONE));
    };

    for direction in [-1.0f32, 1.0] {
        solid(vec![
            p(direction * 0.63, -0.24),
            p(direction * 0.44, -0.88),
            p(direction * 0.1, -0.38),
        ]);
    }

    painter.circle_filled(p(-0.27, -0.04), radius * 0.085, color);
    painter.circle_filled(p(0.27, -0.04), radius * 0.085, color);

    solid(vec![p(-0.08, 0.17), p(0.08, 0.17), p(0.0, 0.3)]);

    let mouth_stroke = Stroke::new((radius * 0.052).clamp(1.0, 2.0), color);
    painter.add(Shape::line(
        arc_points(p(0.0, 0.3), radius * 0.14, 0.12, PI - 0.12, 8),
        mouth_stroke,
    ));

    let whisker = Stroke::new(1.0, with_alpha(color, 160));
    for (x1, y1, x2, y2) in [
        (-0.37, 0.18, -0.82, 0.08),
        (-0.38, 0.3, -0.76, 0.34),
        (0.37, 0.18, 0.82, 0.08),
        (0.38, 0.3, 0.76, 0.34),
    ] {
        painter.line_segment([p(x1, y1), p(x2, y2)], whisker);
    }

    painter.circle_filled(
        p(-0.27, -0.08),
        radius * 0.02,
        with_alpha(Color32::WHITE, 70),
    );
    painter.circle_filled(
        p(0.27, -0.08),
        radius * 0.02,
        with_alpha(Color32::WHITE, 70),
    );
}

pub fn label_galley(
    painter: &Painter,
    text: &str,
    font: eframe::egui::FontId,
    color: Color32,
) -> std::sync::Arc<eframe::egui::Galley> {
    painter.layout_no_wrap(text.to_owned(), font, color)
}
