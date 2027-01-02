//! Découpage Markdown par sections avec sous-chunks glissants sans perte (D029).
//!
//! Corrige la troncature silencieuse sur les longues sections : chaque ligne du document est
//! indexée avec ses numéros de lignes exacts (`start_line..=end_line`), le chemin hiérarchique
//! des titres (`section_path`) et le chevauchement configurable (`overlap_chars`).

use serde::{Deserialize, Serialize};

use crate::frontmatter::{compute_authority_weight, parse_frontmatter, FrontmatterMeta};

pub const DEFAULT_MAX_CHUNK_CHARS: usize = 1_200;
pub const DEFAULT_OVERLAP_CHARS: usize = 180;

/// Paramètres bornés du découpage Markdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkConfig {
    pub max_chars: usize,
    pub overlap_chars: usize,
}

impl Default for ChunkConfig {
    fn default() -> Self {
        Self {
            max_chars: DEFAULT_MAX_CHUNK_CHARS,
            overlap_chars: DEFAULT_OVERLAP_CHARS,
        }
    }
}

impl ChunkConfig {
    pub fn normalized(self) -> Self {
        let max_chars = self.max_chars.clamp(120, 16_000);
        let max_overlap = max_chars / 2;
        let overlap_chars = self.overlap_chars.min(max_overlap);
        Self {
            max_chars,
            overlap_chars,
        }
    }
}

/// Tranche Markdown prête pour l'indexation FTS5 et/ou Qdrant avec citation de lignes exacte.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MarkdownChunk {
    pub rel_path: String,
    pub heading: String,
    pub section_path: String,
    pub chunk_idx: usize,
    pub start_line: usize,
    pub end_line: usize,
    pub body: String,
    pub meta: FrontmatterMeta,
    pub authority_weight: f32,
}

/// Découpe un document Markdown en sections et sous-chunks glissants **sans perte silencieuse**.
///
/// - Extrait le frontmatter YAML en conservant les vrais numéros de lignes 1-indexés.
/// - Ignore les lignes commençant par `#` à l'intérieur des blocs clôturés (```` ``` ```` / `~~~`).
/// - Lorsque le corps d'une section dépasse `config.max_chars`, produit plusieurs sous-chunks
///   avec chevauchement d'au moins `config.overlap_chars` caractères sur frontières de lignes.
pub fn chunk_markdown(rel_path: &str, content: &str, config: &ChunkConfig) -> Vec<MarkdownChunk> {
    let cfg = config.normalized();
    let parsed = parse_frontmatter(content);
    let authority_weight = compute_authority_weight(rel_path, &parsed.meta);

    let mut out = Vec::new();
    let mut heading_stack: Vec<(usize, String)> = Vec::new();
    let mut current_heading = rel_path.to_string();
    let mut current_section_path = rel_path.to_string();
    let mut section_lines: Vec<(usize, &str)> = Vec::new();
    let mut in_code_fence: Option<char> = None;

    for (offset, raw_line) in parsed.body.lines().enumerate() {
        let line_no = parsed.meta.body_start_line + offset;
        let trimmed = raw_line.trim_start();

        // Suivi des blocs de code clôturés (``` ou ~~~) afin d'ignorer les commentaires `#`.
        if let Some(fence_ch) = detect_fence_char(trimmed) {
            match in_code_fence {
                None => in_code_fence = Some(fence_ch),
                Some(active) if active == fence_ch => in_code_fence = None,
                Some(_) => {}
            }
            section_lines.push((line_no, raw_line));
            continue;
        }

        if in_code_fence.is_none() {
            if let Some((level, title)) = parse_atx_heading(trimmed) {
                emit_section_chunks(
                    rel_path,
                    &current_heading,
                    &current_section_path,
                    &section_lines,
                    &parsed.meta,
                    authority_weight,
                    cfg,
                    &mut out,
                );
                section_lines.clear();

                while heading_stack.last().is_some_and(|(lvl, _)| *lvl >= level) {
                    heading_stack.pop();
                }
                heading_stack.push((level, title.to_string()));
                current_heading = title.to_string();
                current_section_path = heading_stack
                    .iter()
                    .map(|(_, t)| t.as_str())
                    .collect::<Vec<_>>()
                    .join(" > ");
                continue;
            }
        }

        section_lines.push((line_no, raw_line));
    }

    emit_section_chunks(
        rel_path,
        &current_heading,
        &current_section_path,
        &section_lines,
        &parsed.meta,
        authority_weight,
        cfg,
        &mut out,
    );

    out
}

fn detect_fence_char(trimmed_start: &str) -> Option<char> {
    if trimmed_start.starts_with("```") {
        Some('`')
    } else if trimmed_start.starts_with("~~~") {
        Some('~')
    } else {
        None
    }
}

fn parse_atx_heading(trimmed_start: &str) -> Option<(usize, &str)> {
    let level = trimmed_start.bytes().take_while(|&b| b == b'#').count();
    if !(1..=6).contains(&level) {
        return None;
    }
    let rest = trimmed_start.get(level..)?;
    if !rest.is_empty() && !rest.starts_with(' ') && !rest.starts_with('\t') {
        return None;
    }
    let title = rest.trim().trim_end_matches('#').trim();
    if title.is_empty() {
        None
    } else {
        Some((level, title))
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_section_chunks(
    rel_path: &str,
    heading: &str,
    section_path: &str,
    lines: &[(usize, &str)],
    meta: &FrontmatterMeta,
    authority_weight: f32,
    cfg: ChunkConfig,
    out: &mut Vec<MarkdownChunk>,
) {
    // Retire les lignes vides en tête et en queue de section pour des citations précises.
    let first_non_empty = lines.iter().position(|(_, l)| !l.trim().is_empty());
    let last_non_empty = lines.iter().rposition(|(_, l)| !l.trim().is_empty());
    let (Some(first_idx), Some(last_idx)) = (first_non_empty, last_non_empty) else {
        return;
    };
    let Some(trimmed_lines) = lines.get(first_idx..=last_idx) else {
        return;
    };

    // Découpe toute ligne individuelle géante dépassant `cfg.max_chars` en sous-segments UTF-8
    // sûrs tout en préservant son numéro de ligne exact.
    let mut atomic_units: Vec<(usize, String)> = Vec::with_capacity(trimmed_lines.len());
    for &(line_no, text) in trimmed_lines {
        if text.chars().count() <= cfg.max_chars {
            atomic_units.push((line_no, text.to_string()));
        } else {
            for piece in split_long_line_utf8(text, cfg.max_chars, cfg.overlap_chars) {
                atomic_units.push((line_no, piece));
            }
        }
    }

    let total_units = atomic_units.len();
    let mut cursor: usize = 0;

    while cursor < total_units {
        let mut buf = String::new();
        let mut end = cursor;
        let mut char_count: usize = 0;

        while end < total_units {
            let Some((_, unit_text)) = atomic_units.get(end) else {
                break;
            };
            let unit_chars = unit_text.chars().count();
            let extra = if buf.is_empty() { 0 } else { 1 };
            if !buf.is_empty() && char_count + extra + unit_chars > cfg.max_chars {
                break;
            }
            if !buf.is_empty() {
                buf.push('\n');
                char_count += 1;
            }
            buf.push_str(unit_text);
            char_count += unit_chars;
            end += 1;
        }

        // Garantie de progression stricte même en cas limite.
        if end == cursor {
            if let Some((_, unit_text)) = atomic_units.get(cursor) {
                buf.push_str(unit_text);
            }
            end = cursor + 1;
        }

        let start_line = atomic_units.get(cursor).map_or(1, |(ln, _)| *ln);
        let end_line = atomic_units
            .get(end.saturating_sub(1))
            .map_or(start_line, |(ln, _)| *ln);

        let trimmed_body = buf.trim();
        if !trimmed_body.is_empty() {
            let chunk_idx = out.len();
            out.push(MarkdownChunk {
                rel_path: rel_path.to_string(),
                heading: heading.to_string(),
                section_path: section_path.to_string(),
                chunk_idx,
                start_line,
                end_line,
                body: trimmed_body.to_string(),
                meta: meta.clone(),
                authority_weight,
            });
        }

        if end >= total_units {
            break;
        }

        // Recule depuis `end` pour couvrir `cfg.overlap_chars` caractères tout en garantissant
        // une avancée stricte (`next_cursor > cursor`).
        let mut next_cursor = end;
        if cfg.overlap_chars > 0 {
            let mut overlap_acc: usize = 0;
            let mut probe = end;
            while probe > cursor + 1 {
                probe -= 1;
                let Some((_, unit_text)) = atomic_units.get(probe) else {
                    break;
                };
                overlap_acc += unit_text.chars().count() + 1;
                next_cursor = probe;
                if overlap_acc >= cfg.overlap_chars {
                    break;
                }
            }
        }
        cursor = next_cursor.max(cursor + 1);
    }
}

fn split_long_line_utf8(line: &str, max_chars: usize, overlap_chars: usize) -> Vec<String> {
    let chars: Vec<char> = line.chars().collect();
    let total = chars.len();
    if total <= max_chars {
        return vec![line.to_string()];
    }

    let step_min = max_chars.saturating_sub(overlap_chars).max(1);
    let mut parts = Vec::new();
    let mut start = 0usize;

    while start < total {
        let hard_end = (start + max_chars).min(total);
        let mut cut = hard_end;
        if hard_end < total {
            // Préfère une coupure sur espace dans le dernier tiers de la fenêtre.
            let min_word_cut = start + (max_chars * 2 / 3);
            let mut probe = hard_end;
            while probe > min_word_cut {
                probe -= 1;
                if chars.get(probe).is_some_and(|c| c.is_whitespace()) {
                    cut = probe;
                    break;
                }
            }
        }
        if cut <= start {
            cut = hard_end;
        }
        if let Some(slice) = chars.get(start..cut) {
            let seg: String = slice.iter().collect();
            let trimmed = seg.trim();
            if !trimmed.is_empty() {
                parts.push(trimmed.to_string());
            }
        }
        if cut >= total {
            break;
        }
        let next_start = cut.saturating_sub(overlap_chars);
        start = next_start.max(start + step_min).min(total);
    }

    parts
}

/// Coupe un extrait au dernier mot entier avant `max_chars` caractères et ajoute `…`
/// lorsqu'une troncature a lieu.
pub fn excerpt_whole_words(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let head: String = s.chars().take(max_chars).collect();
    let whole = head
        .rfind(char::is_whitespace)
        .and_then(|cut| head.get(..cut))
        .map(str::trim_end)
        .filter(|kept| !kept.is_empty())
        .unwrap_or(&head);
    format!("{whole}…")
}

#[cfg(test)]
mod tests {
    use super::{chunk_markdown, excerpt_whole_words, ChunkConfig};

    #[test]
    fn splits_long_section_without_dropping_tail_content() {
        let mut md =
            String::from("---\ntype: decisions\nstatus: active\n---\n# Registre\n## D029\n");
        for i in 0..80 {
            md.push_str(&format!(
                "Ligne {i:02} : détail important sur la règle D029 et la pièce P-017 vérifiée.\n"
            ));
        }
        md.push_str("Marqueur final SENTINEL_FIN_SECTION_D029 présent en bas de section.\n");

        let chunks = chunk_markdown(
            "04-Decisions/Registre.md",
            &md,
            &ChunkConfig {
                max_chars: 600,
                overlap_chars: 120,
            },
        );
        assert!(
            chunks.len() >= 8,
            "attendu plusieurs sous-chunks, obtenu {}",
            chunks.len()
        );
        assert!(
            chunks
                .iter()
                .any(|c| c.body.contains("SENTINEL_FIN_SECTION_D029")),
            "la fin d'une longue section ne doit jamais être perdue"
        );
        assert_eq!(chunks[0].section_path, "Registre > D029");
        assert!(chunks[0].start_line >= 7);
        assert!(chunks[1].start_line <= chunks[0].end_line);
    }

    #[test]
    fn ignores_hash_comments_inside_code_fences() {
        let md = "# Guide\n```bash\n# Ceci est un commentaire bash, pas un titre\necho ok\n```\nSuite du guide.\n";
        let chunks = chunk_markdown("guide.md", md, &ChunkConfig::default());
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].heading, "Guide");
        assert!(chunks[0].body.contains("# Ceci est un commentaire bash"));
    }

    #[test]
    fn excerpt_cuts_on_whole_word() {
        assert_eq!(
            excerpt_whole_words("établissements d'enseignement publics", 22),
            "établissements…"
        );
    }
}
