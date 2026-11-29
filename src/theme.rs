use eframe::egui;
use std::sync::Arc;

pub const ACCENT: egui::Color32 = egui::Color32::from_rgb(247, 197, 124);
pub const ACCENT_SOFT: egui::Color32 = egui::Color32::from_rgb(255, 221, 166);
pub const ACCENT_DARK: egui::Color32 = egui::Color32::from_rgb(43, 31, 17);
pub const TEXT: egui::Color32 = egui::Color32::from_rgb(242, 237, 228);
pub fn panel() -> egui::Color32 {
    egui::Color32::from_rgba_unmultiplied(20, 18, 19, 231)
}

pub fn border() -> egui::Color32 {
    egui::Color32::from_rgba_unmultiplied(255, 245, 232, 22)
}

const HEADING_FAMILY: &str = "kitty-heading";

pub fn heading(size: f32) -> egui::FontId {
    egui::FontId::new(
        size,
        egui::FontFamily::Name(Arc::from(HEADING_FAMILY)),
    )
}

pub fn body(size: f32) -> egui::FontId {
    egui::FontId::new(size, egui::FontFamily::Proportional)
}

pub fn mono(size: f32) -> egui::FontId {
    egui::FontId::new(size, egui::FontFamily::Monospace)
}

pub fn configure(ctx: &egui::Context) {
    ctx.set_theme(egui::ThemePreference::Dark);

    let mut fonts = egui::FontDefinitions::default();
    let mut proportional = fonts
        .families
        .get(&egui::FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    let mut monospace = fonts
        .families
        .get(&egui::FontFamily::Monospace)
        .cloned()
        .unwrap_or_default();

    let regular = load_windows_font("segoeui.ttf");
    let semibold = load_windows_font("seguisb.ttf");
    let mono_bytes = load_windows_font("consola.ttf");

    if let Some(bytes) = regular {
        fonts.font_data.insert(
            "kitty-ui".to_owned(),
            Arc::new(egui::FontData::from_owned(bytes)),
        );
        proportional.insert(0, "kitty-ui".to_owned());
    }
    if let Some(bytes) = semibold {
        fonts.font_data.insert(
            "kitty-heading".to_owned(),
            Arc::new(egui::FontData::from_owned(bytes)),
        );
    }
    if let Some(bytes) = mono_bytes {
        fonts.font_data.insert(
            "kitty-mono".to_owned(),
            Arc::new(egui::FontData::from_owned(bytes)),
        );
        monospace.insert(0, "kitty-mono".to_owned());
    }

    let mut heading_family = Vec::new();
    if fonts.font_data.contains_key(HEADING_FAMILY) {
        heading_family.push(HEADING_FAMILY.to_owned());
    }
    heading_family.extend(proportional.iter().cloned());

    fonts
        .families
        .insert(egui::FontFamily::Proportional, proportional);
    fonts.families.insert(egui::FontFamily::Monospace, monospace);
    fonts.families.insert(
        egui::FontFamily::Name(Arc::from(HEADING_FAMILY)),
        heading_family,
    );
    ctx.set_fonts(fonts);

    let mut style = (*ctx.global_style()).clone();
    style.text_styles.insert(
        egui::TextStyle::Heading,
        egui::FontId::new(
            24.0,
            egui::FontFamily::Name(Arc::from(HEADING_FAMILY)),
        ),
    );
    style
        .text_styles
        .insert(egui::TextStyle::Body, body(14.0));
    style
        .text_styles
        .insert(egui::TextStyle::Button, body(14.0));
    style
        .text_styles
        .insert(egui::TextStyle::Small, body(12.0));
    style
        .text_styles
        .insert(egui::TextStyle::Monospace, mono(12.0));
    style.spacing.item_spacing = egui::vec2(8.0, 8.0);
    ctx.set_global_style(style);

    let mut visuals = egui::Visuals::dark();
    visuals.override_text_color = Some(TEXT);
    visuals.hyperlink_color = ACCENT;
    visuals.selection.bg_fill = ACCENT;
    visuals.selection.stroke = egui::Stroke::new(1.0, ACCENT_DARK);
    visuals.panel_fill = egui::Color32::TRANSPARENT;
    visuals.window_fill = panel();
    visuals.window_stroke = egui::Stroke::new(1.0, border());
    ctx.set_visuals(visuals);
}

fn load_windows_font(file: &str) -> Option<Vec<u8>> {
    let windir = std::env::var_os("WINDIR")?;
    let path = std::path::PathBuf::from(windir).join("Fonts").join(file);
    std::fs::read(path).ok()
}
