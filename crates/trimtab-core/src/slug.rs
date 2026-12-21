//! Validation stricte des identifiants (*slugs*) contre les injections et traversées de chemin.

use thiserror::Error;

const MAX_SLUG_LEN: usize = 64;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SlugError {
    #[error("le champ '{field}' ne peut pas être vide")]
    Empty { field: String },
    #[error("le champ '{field}' dépasse la longueur maximale autorisée ({max} caractères)")]
    TooLong { field: String, max: usize },
    #[error("le champ '{field}' contient un caractère ou un format invalide ('{value}')")]
    InvalidFormat { field: String, value: String },
}

/// Valide un identifiant canonique (`[a-z0-9][a-z0-9_-]{0,63}`), refusant toute traversée (`..`, `/`, `\`).
pub fn validate_slug(value: &str, field: &str) -> Result<(), SlugError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(SlugError::Empty {
            field: field.to_string(),
        });
    }
    if trimmed.len() > MAX_SLUG_LEN {
        return Err(SlugError::TooLong {
            field: field.to_string(),
            max: MAX_SLUG_LEN,
        });
    }
    let mut bytes = trimmed.bytes();
    let Some(first) = bytes.next() else {
        return Err(SlugError::Empty {
            field: field.to_string(),
        });
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err(SlugError::InvalidFormat {
            field: field.to_string(),
            value: value.to_string(),
        });
    }
    if !bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_') {
        return Err(SlugError::InvalidFormat {
            field: field.to_string(),
            value: value.to_string(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::validate_slug;

    #[test]
    fn validates_safe_slugs_and_rejects_traversal() {
        assert!(validate_slug("trimtab-core", "project_id").is_ok());
        assert!(validate_slug("prod_eu_01", "target_id").is_ok());
        assert!(validate_slug("", "project_id").is_err());
        assert!(validate_slug("../etc", "project_id").is_err());
        assert!(validate_slug("UpperCase", "project_id").is_err());
        assert!(validate_slug("-leading-dash", "project_id").is_err());
        assert!(validate_slug(&"a".repeat(65), "project_id").is_err());
    }
}
