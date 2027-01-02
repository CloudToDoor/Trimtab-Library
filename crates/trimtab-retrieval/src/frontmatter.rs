//! Extraction déterministe du frontmatter YAML en tête des notes Markdown
//! et calcul du poids d'autorité documentaire (D029).

use serde::{Deserialize, Serialize};

/// Statut de validité d'une note ou d'une décision documentaire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DocStatus {
    #[default]
    Active,
    Draft,
    Superseded,
    Archived,
}

impl DocStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Draft => "draft",
            Self::Superseded => "superseded",
            Self::Archived => "archived",
        }
    }

    pub fn parse_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "draft" | "brouillon" | "wip" | "proposition" => Self::Draft,
            "superseded" | "remplace" | "remplacée" | "obsolete" | "obsolète" | "deprecated" => {
                Self::Superseded
            }
            "archived" | "archive" | "archivée" | "clos" | "closed" => Self::Archived,
            _ => Self::Active,
        }
    }

    pub const fn is_superseded_or_archived(self) -> bool {
        matches!(self, Self::Superseded | Self::Archived)
    }
}

/// Métadonnées extraites du frontmatter YAML d'une note Markdown.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FrontmatterMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc_type: Option<String>,
    #[serde(default)]
    pub status: DocStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supersedes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Numéro de ligne 1-indexé où débute le corps Markdown (après la ligne de fermeture `---`).
    pub body_start_line: usize,
}

impl FrontmatterMeta {
    /// Retourne la date de mise à jour la plus précise disponible (`updated_at` puis `updated`).
    pub fn effective_updated(&self) -> Option<&str> {
        self.updated_at.as_deref().or(self.updated.as_deref())
    }

    /// Vrai si le document est marqué supplanté ou archivé (via `status` ou `superseded_by`).
    pub fn is_deprecated(&self) -> bool {
        self.status.is_superseded_or_archived() || self.superseded_by.is_some()
    }
}

/// Résultat du découpage frontmatter + corps Markdown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMarkdown<'a> {
    pub meta: FrontmatterMeta,
    pub body: &'a str,
}

/// Extrait le bloc frontmatter `--- ... ---` s'il est présent au tout début du document.
/// Ne nécessite aucun parseur YAML externe et tolère le BOM UTF-8 ainsi que `\r\n`.
pub fn parse_frontmatter(raw: &str) -> ParsedMarkdown<'_> {
    let trimmed_bom = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let mut lines = trimmed_bom.split('\n');
    let Some(first_line) = lines.next() else {
        return ParsedMarkdown {
            meta: FrontmatterMeta {
                body_start_line: 1,
                ..FrontmatterMeta::default()
            },
            body: trimmed_bom,
        };
    };

    if first_line.trim() != "---" {
        return ParsedMarkdown {
            meta: FrontmatterMeta {
                body_start_line: 1,
                ..FrontmatterMeta::default()
            },
            body: trimmed_bom,
        };
    }

    let mut meta = FrontmatterMeta {
        body_start_line: 1,
        ..FrontmatterMeta::default()
    };
    let mut consumed_bytes = first_line.len();
    if trimmed_bom.as_bytes().get(consumed_bytes) == Some(&b'\n') {
        consumed_bytes += 1;
    }

    let mut line_num: usize = 1;
    let mut active_list_key: Option<&'static str> = None;
    let mut closed = false;

    for line in lines {
        line_num += 1;
        consumed_bytes += line.len();
        if trimmed_bom.as_bytes().get(consumed_bytes) == Some(&b'\n') {
            consumed_bytes += 1;
        }

        let clean = line.trim();
        if clean == "---" || clean == "..." {
            closed = true;
            meta.body_start_line = line_num + 1;
            break;
        }
        if clean.is_empty() || clean.starts_with('#') {
            continue;
        }

        if let Some(item) = clean.strip_prefix("- ") {
            if let Some(key) = active_list_key {
                let val = unquote_yaml_scalar(item);
                if !val.is_empty() {
                    push_list_value(&mut meta, key, val);
                }
            }
            continue;
        }

        active_list_key = None;
        let Some((raw_key, raw_val)) = clean.split_once(':') else {
            continue;
        };
        let key = raw_key.trim().to_ascii_lowercase();
        let val_trimmed = raw_val.trim();

        match key.as_str() {
            "type" | "doc_type" => {
                let val = unquote_yaml_scalar(val_trimmed);
                if !val.is_empty() {
                    meta.doc_type = Some(val);
                }
            }
            "status" | "statut" => {
                let val = unquote_yaml_scalar(val_trimmed);
                if !val.is_empty() {
                    meta.status = DocStatus::parse_lossy(&val);
                }
            }
            "updated" | "date" => {
                let val = unquote_yaml_scalar(val_trimmed);
                if !val.is_empty() {
                    meta.updated = Some(val);
                }
            }
            "updated_at" => {
                let val = unquote_yaml_scalar(val_trimmed);
                if !val.is_empty() {
                    meta.updated_at = Some(val);
                }
            }
            "decision" | "adr" => {
                let val = unquote_yaml_scalar(val_trimmed);
                if !val.is_empty() {
                    meta.decision = Some(val);
                }
            }
            "superseded_by" => {
                let val = unquote_yaml_scalar(val_trimmed);
                if !val.is_empty() && !val.eq_ignore_ascii_case("null") {
                    meta.superseded_by = Some(val);
                    if meta.status == DocStatus::Active {
                        meta.status = DocStatus::Superseded;
                    }
                }
            }
            "supersedes" => {
                if val_trimmed.is_empty() {
                    active_list_key = Some("supersedes");
                } else {
                    for entry in parse_inline_list(val_trimmed) {
                        push_list_value(&mut meta, "supersedes", entry);
                    }
                }
            }
            "tags" => {
                if val_trimmed.is_empty() {
                    active_list_key = Some("tags");
                } else {
                    for entry in parse_inline_list(val_trimmed) {
                        push_list_value(&mut meta, "tags", entry);
                    }
                }
            }
            _ => {}
        }
    }

    if !closed {
        return ParsedMarkdown {
            meta: FrontmatterMeta {
                body_start_line: 1,
                ..FrontmatterMeta::default()
            },
            body: trimmed_bom,
        };
    }

    let body = trimmed_bom.get(consumed_bytes..).unwrap_or("");
    ParsedMarkdown { meta, body }
}

fn push_list_value(meta: &mut FrontmatterMeta, key: &str, value: String) {
    let target = match key {
        "supersedes" => &mut meta.supersedes,
        "tags" => &mut meta.tags,
        _ => return,
    };
    if !target.iter().any(|v| v == &value) {
        target.push(value);
    }
}

fn parse_inline_list(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return inner
            .split(',')
            .map(unquote_yaml_scalar)
            .filter(|s| !s.is_empty())
            .collect();
    }
    let single = unquote_yaml_scalar(trimmed);
    if single.is_empty() || single.eq_ignore_ascii_case("null") {
        Vec::new()
    } else {
        vec![single]
    }
}

fn unquote_yaml_scalar(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 {
        if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
            return inner.trim().to_string();
        }
        if let Some(inner) = trimmed
            .strip_prefix('\'')
            .and_then(|s| s.strip_suffix('\''))
        {
            return inner.trim().to_string();
        }
    }
    trimmed.to_string()
}

/// Calcule un poids d'autorité déterministe (`0.20..=1.40`) combinant la hiérarchie
/// documentaire du vault (ex. `04-Decisions/` fait foi devant `07-Sujets/`) et le statut
/// de cycle de vie (`active`, `draft`, `superseded`, `archived`).
pub fn compute_authority_weight(rel_path: &str, meta: &FrontmatterMeta) -> f32 {
    let norm_path = rel_path.replace('\\', "/").to_ascii_lowercase();
    let doc_type = meta
        .doc_type
        .as_deref()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    let base: f32 = if norm_path.starts_with("04-decisions/")
        || matches!(doc_type.as_str(), "decisions" | "decision" | "adr")
    {
        1.35
    } else if norm_path.starts_with("03-architecture/")
        || matches!(doc_type.as_str(), "architecture" | "rfc" | "spec")
    {
        1.20
    } else if norm_path.starts_with("02-produit-pld/")
        || matches!(doc_type.as_str(), "pld" | "produit" | "product")
    {
        1.15
    } else if norm_path.starts_with("05-operations/")
        || matches!(doc_type.as_str(), "operations" | "runbook" | "ops")
    {
        1.10
    } else if norm_path.starts_with("01-vision/") || doc_type == "vision" {
        1.05
    } else if norm_path.starts_with("06-journal/") || doc_type == "journal" {
        1.00
    } else if norm_path.starts_with("07-sujets/")
        || matches!(doc_type.as_str(), "etude" | "veille" | "benchmark")
    {
        0.85
    } else if norm_path.starts_with("90-archives/") {
        0.30
    } else {
        1.00
    };

    let status_factor: f32 = match meta.status {
        DocStatus::Active => 1.0,
        DocStatus::Draft => 0.75,
        DocStatus::Superseded => 0.35,
        DocStatus::Archived => 0.25,
    };

    let superseded_penalty: f32 = if meta.superseded_by.is_some()
        && !matches!(meta.status, DocStatus::Superseded | DocStatus::Archived)
    {
        0.35
    } else {
        1.0
    };

    let raw = base * status_factor * superseded_penalty;
    ((raw * 1000.0).round() / 1000.0).clamp(0.15, 1.50)
}

#[cfg(test)]
mod tests {
    use super::{compute_authority_weight, parse_frontmatter, DocStatus};

    #[test]
    fn parses_frontmatter_and_body_line_offset() {
        let md = "---\ntype: decisions\nstatus: active\nupdated: \"2027-01-02\"\nsupersedes: [D017, D025]\ntags:\n  - oidc\n  - retrieval\n---\n# Registre\nContenu\n";
        let parsed = parse_frontmatter(md);
        assert_eq!(parsed.meta.doc_type.as_deref(), Some("decisions"));
        assert_eq!(parsed.meta.status, DocStatus::Active);
        assert_eq!(parsed.meta.updated.as_deref(), Some("2027-01-02"));
        assert_eq!(parsed.meta.supersedes, vec!["D017", "D025"]);
        assert_eq!(parsed.meta.tags, vec!["oidc", "retrieval"]);
        assert_eq!(parsed.meta.body_start_line, 10);
        assert!(parsed.body.starts_with("# Registre"));
    }

    #[test]
    fn authority_ranks_active_decisions_above_studies_and_superseded() {
        let active_dec = parse_frontmatter("---\ntype: decisions\nstatus: active\n---\nbody");
        let active_study = parse_frontmatter("---\ntype: etude\nstatus: active\n---\nbody");
        let superseded = parse_frontmatter(
            "---\ntype: decisions\nstatus: active\nsuperseded_by: D029\n---\nbody",
        );

        let w_dec = compute_authority_weight("04-Decisions/Registre.md", &active_dec.meta);
        let w_study = compute_authority_weight("07-Sujets/Etude.md", &active_study.meta);
        let w_old = compute_authority_weight("04-Decisions/Ancienne.md", &superseded.meta);

        assert!(w_dec > w_study);
        assert!(w_study > w_old);
        assert!(superseded.meta.is_deprecated());
    }
}
