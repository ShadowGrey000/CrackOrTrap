//! Shows the small Markdown subset that AI replies use: headings, bullets, bold, code and rules.

use eframe::egui::{self, text::LayoutJob, FontId, RichText, TextFormat, Vec2};

use super::styles::{self, StylePalette};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Span {
    Plain,
    Strong,
    Code,
}

/// Split a line into plain, `**strong**` (or `*emphasized*`) and `` `code` `` pieces. Markers without
/// a closing partner stay visible as normal text.
fn inline_spans(line: &str) -> Vec<(Span, &str)> {
    fn push<'a>(out: &mut Vec<(Span, &'a str)>, kind: Span, text: &'a str) {
        if !text.is_empty() {
            out.push((kind, text));
        }
    }

    fn split<'a>(line: &'a str, outer: Span, out: &mut Vec<(Span, &'a str)>) {
        let mut plain_start = 0;
        let mut i = 0;
        while i < line.len() {
            let rest = &line[i..];
            let found = [("`", Span::Code), ("**", Span::Strong), ("*", Span::Strong)]
                .into_iter()
                .find(|(marker, _)| rest.starts_with(marker))
                .and_then(|(marker, kind)| {
                    let inner = &rest[marker.len()..];
                    let len = inner.find(marker)?;
                    let text = &inner[..len];
                    // "2 * 3 * 4" and globs such as "*.exe, *.dll" are not emphasis.
                    let is_markup = !text.is_empty()
                        && (kind == Span::Code
                            || !(text.starts_with([' ', '.', '*']) || text.ends_with(' ')));
                    is_markup.then_some((marker, kind, text))
                });
            if let Some((marker, kind, text)) = found {
                push(out, outer, &line[plain_start..i]);
                if kind == Span::Code {
                    push(out, kind, text);
                } else {
                    split(text, Span::Strong, out);
                }
                i += text.len() + 2 * marker.len();
                plain_start = i;
            } else {
                // Step over "**" as a whole, so its second star does not start an emphasis.
                i += if rest.starts_with("**") {
                    2
                } else {
                    rest.chars().next().map_or(1, char::len_utf8)
                };
            }
        }
        push(out, outer, &line[plain_start..]);
    }

    let mut out = Vec::new();
    split(line, Span::Plain, &mut out);
    out
}

fn inline_job(line: &str, size: f32, pal: StylePalette, strong_line: bool) -> LayoutJob {
    let mut job = LayoutJob::default();
    for (kind, text) in inline_spans(line) {
        let strong = strong_line || kind == Span::Strong;
        let mut format = TextFormat {
            font_id: FontId::proportional(size),
            color: if strong { pal.text_strong } else { pal.text },
            ..Default::default()
        };
        match kind {
            Span::Code => {
                format.font_id = FontId::monospace(size - 1.0);
                format.background = pal.card_alt;
                format.color = pal.accent;
            }
            // The bundled fonts have no bold face, so an underline makes the difference visible.
            Span::Strong if !strong_line => format.underline = egui::Stroke::new(1.0_f32, pal.border),
            _ => {}
        }
        job.append(text, 0.0, format);
    }
    job
}

/// `- item`, `* item`, `• item` or `12. item` as (marker to show, item text).
fn list_item(line: &str) -> Option<(&str, &str)> {
    for marker in ["- ", "* ", "• ", "+ "] {
        if let Some(rest) = line.strip_prefix(marker) {
            return Some(("•", rest.trim_start()));
        }
    }
    let digits = line.bytes().take_while(u8::is_ascii_digit).count();
    if (1..=2).contains(&digits) && line[digits..].starts_with(". ") {
        return Some((&line[..=digits], line[digits + 2..].trim_start()));
    }
    None
}

pub fn show(ui: &mut egui::Ui, text: &str, size: f32) {
    let pal = styles::current(ui);
    let mut in_code_block = false;
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y = 5.0;
        for raw in text.lines() {
            let line = raw.trim();
            if line.starts_with("```") {
                in_code_block = !in_code_block;
            } else if in_code_block || line.starts_with('|') {
                ui.label(RichText::new(raw.trim_end()).font(FontId::monospace(size - 1.0)).color(pal.text));
            } else if line.is_empty() {
                ui.add_space(3.0);
            } else if matches!(line, "---" | "***" | "___") {
                ui.separator();
            } else if line.starts_with('#') && line.trim_start_matches('#').starts_with(' ') {
                ui.add_space(3.0);
                ui.label(inline_job(line.trim_start_matches('#').trim(), size + 2.0, pal, true));
            } else if let Some((marker, item)) = list_item(line) {
                let indent = (raw.len() - raw.trim_start().len()).min(12) as f32 * 4.0;
                ui.horizontal_top(|ui| {
                    ui.add_space(indent + 6.0);
                    ui.label(RichText::new(marker).size(size).color(pal.accent));
                    ui.allocate_ui(Vec2::new(ui.available_width(), 0.0), |ui| {
                        ui.add(egui::Label::new(inline_job(item, size, pal, false)).wrap());
                    });
                });
            } else {
                ui.label(inline_job(line, size, pal, false));
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_markup_is_split_and_plain_stars_are_kept() {
        use Span::*;
        assert_eq!(
            inline_spans("**No:** `a*b*` is *fine* ü"),
            [(Strong, "No:"), (Plain, " "), (Code, "a*b*"), (Plain, " is "), (Strong, "fine"), (Plain, " ü")]
        );
        assert_eq!(
            inline_spans("**APIs (`GetDC`):** ok"),
            [(Strong, "APIs ("), (Code, "GetDC"), (Strong, "):"), (Plain, " ok")]
        );
        for plain in ["2 * 3 * 4", "*.exe, *.dll", "open **bold", "a ` b", "****", "ü*"] {
            assert_eq!(inline_spans(plain), [(Plain, plain)], "{plain}");
        }
    }

    #[test]
    fn list_markers_are_recognized() {
        assert_eq!(list_item("* one"), Some(("•", "one")));
        assert_eq!(list_item("12. twelve"), Some(("12.", "twelve")));
        assert_eq!(list_item("2026. year"), None);
        assert_eq!(list_item("**bold** start"), None);
    }
}
