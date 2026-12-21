//! Résolution sécurisée de secrets (`<VAR>_FILE` prioritaire sur `<VAR>`, D010)
//! et comparaison en temps constant sans `unsafe`.

use std::fmt;
use std::path::Path;

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

/// Chaîne secrète dont les implémentations `Debug` et `Display` masquent toujours la valeur.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Expose explicitement la valeur brute du secret pour un usage ciblé.
    pub fn expose_secret(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[derive(Debug, Error)]
pub enum SecretError {
    #[error("impossible de lire le fichier secret '{path}' référencé par {var_name} : {source}")]
    ReadFile {
        var_name: String,
        path: String,
        source: std::io::Error,
    },
    #[error("le fichier secret référencé par {var_name} est vide")]
    EmptyFile { var_name: String },
}

/// Résout un secret depuis `<ENV_NAME>_FILE` (Docker secrets / OpenBao) en priorité,
/// sinon depuis `<ENV_NAME>` (D010). Ne journalise jamais la valeur du secret.
pub fn resolve_secret(env_name: &str) -> Result<Option<SecretString>, SecretError> {
    resolve_secret_with(|key| std::env::var(key).ok(), env_name)
}

/// Variante testable permettant d'injecter une source d'environnement déterministe.
pub fn resolve_secret_with<F>(
    lookup: F,
    env_name: &str,
) -> Result<Option<SecretString>, SecretError>
where
    F: Fn(&str) -> Option<String>,
{
    let file_var = format!("{env_name}_FILE");
    if let Some(path_str) = lookup(&file_var) {
        let trimmed_path = path_str.trim();
        if !trimmed_path.is_empty() {
            let content = std::fs::read_to_string(Path::new(trimmed_path)).map_err(|source| {
                SecretError::ReadFile {
                    var_name: file_var.clone(),
                    path: trimmed_path.to_string(),
                    source,
                }
            })?;
            let secret = content.trim_end_matches(&['\r', '\n'][..]).to_string();
            if secret.is_empty() {
                return Err(SecretError::EmptyFile { var_name: file_var });
            }
            return Ok(Some(SecretString::new(secret)));
        }
    }

    if let Some(val) = lookup(env_name) {
        let secret = val.trim_end_matches(&['\r', '\n'][..]).to_string();
        if !secret.is_empty() {
            return Ok(Some(SecretString::new(secret)));
        }
    }

    Ok(None)
}

/// Compare deux tranches d'octets en temps constant sans fuite de longueur, via double HMAC-SHA256
/// à clé éphémère aléatoire de 256 bits (`getrandom`). Zéro `unsafe`.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut key = [0u8; 32];
    if getrandom::fill(&mut key).is_err() {
        return false;
    }
    let Ok(mut mac_a) = HmacSha256::new_from_slice(&key) else {
        return false;
    };
    let Ok(mut mac_b) = HmacSha256::new_from_slice(&key) else {
        return false;
    };
    mac_a.update(a);
    mac_b.update(b);
    let tag_a = mac_a.finalize().into_bytes();
    let tag_b = mac_b.finalize().into_bytes();

    // Comparaison constante octet par octet sur les 32 octets des deux tags.
    let mut diff = 0u8;
    for (x, y) in tag_a.iter().zip(tag_b.iter()) {
        diff |= x ^ y;
    }
    diff == 0 && a.len() == b.len()
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use tempfile::tempdir;

    use super::{ct_eq, resolve_secret_with, SecretString};

    #[test]
    fn secret_string_redacts_debug_and_display() {
        let s = SecretString::new("super-secret-value");
        assert_eq!(format!("{s:?}"), "SecretString([REDACTED])");
        assert_eq!(format!("{s}"), "[REDACTED]");
        assert_eq!(s.expose_secret(), "super-secret-value");
    }

    #[test]
    fn resolves_file_secret_before_env_var() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("api.secret");
        std::fs::write(&path, "from-openbao\r\n").expect("write");

        let mut env = HashMap::new();
        env.insert("DEMO_TOKEN_FILE".to_string(), path.display().to_string());
        env.insert("DEMO_TOKEN".to_string(), "from-env".to_string());

        let resolved = resolve_secret_with(|k| env.get(k).cloned(), "DEMO_TOKEN")
            .expect("resolve")
            .expect("some");
        assert_eq!(resolved.expose_secret(), "from-openbao");
    }

    #[test]
    fn rejects_empty_secret_file() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("empty.secret");
        std::fs::write(&path, "\n").expect("write");

        let mut env = HashMap::new();
        env.insert("DEMO_TOKEN_FILE".to_string(), path.display().to_string());

        assert!(resolve_secret_with(|k| env.get(k).cloned(), "DEMO_TOKEN").is_err());
    }

    #[test]
    fn constant_time_equality_handles_equal_and_different_slices() {
        assert!(ct_eq(b"token-abc-123", b"token-abc-123"));
        assert!(!ct_eq(b"token-abc-123", b"token-abc-124"));
        assert!(!ct_eq(b"short", b"longer-token"));
        assert!(ct_eq(b"", b""));
    }
}
