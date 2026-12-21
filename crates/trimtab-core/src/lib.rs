//! # `trimtab-core`
//!
//! Socle technique commun, sobre et Zero Trust de la famille **Trimtab**
//! (`Trimtab-Community`, `Trimtab-Enterprise`, `Trimtab-Bridge`) sous double licence
//! **`Apache-2.0 OR MIT`**.
//!
//! - Résolution prioritaire de secrets par fichier (`<VAR>_FILE`, puis `<VAR>` — D010).
//! - Comparaison en temps constant sans `unsafe` (HMAC-SHA256 à clé éphémère aléatoire).
//! - Masquage défensif des secrets et identifiants dans les journaux et sorties.
//! - Validation stricte d'identifiants (*slugs*) anti-traversal et horodatage UTC RFC 3339.

#![forbid(unsafe_code)]

pub mod redact;
pub mod secret;
pub mod slug;
pub mod time;

use serde::{Deserialize, Serialize};

pub use redact::redact_secrets;
pub use secret::{ct_eq, resolve_secret, resolve_secret_with, SecretError, SecretString};
pub use slug::{validate_slug, SlugError};
pub use time::{now_unix_secs, now_utc_iso};

/// État de santé normalisé partagé entre tous les composants Trimtab.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthState {
    Ok,
    Degraded,
    Down,
}

impl HealthState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Degraded => "degraded",
            Self::Down => "down",
        }
    }

    /// Retourne l'état le plus sévère entre `self` et `other`.
    pub const fn worst(self, other: Self) -> Self {
        match (self, other) {
            (Self::Down, _) | (_, Self::Down) => Self::Down,
            (Self::Degraded, _) | (_, Self::Degraded) => Self::Degraded,
            (Self::Ok, Self::Ok) => Self::Ok,
        }
    }
}

/// Profil d'activation modulaire de la suite Trimtab (D028).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleProfile {
    Community,
    Map,
    Watch,
    Compass,
    Trio,
    Bridge,
}

impl ModuleProfile {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Community => "community",
            Self::Map => "map",
            Self::Watch => "watch",
            Self::Compass => "compass",
            Self::Trio => "trio",
            Self::Bridge => "bridge",
        }
    }

    pub fn from_str_slug(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "community" => Some(Self::Community),
            "map" => Some(Self::Map),
            "watch" => Some(Self::Watch),
            "compass" => Some(Self::Compass),
            "trio" => Some(Self::Trio),
            "bridge" => Some(Self::Bridge),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{HealthState, ModuleProfile};

    #[test]
    fn health_state_worst_orders_severity_correctly() {
        assert_eq!(HealthState::Ok.worst(HealthState::Ok), HealthState::Ok);
        assert_eq!(
            HealthState::Ok.worst(HealthState::Degraded),
            HealthState::Degraded
        );
        assert_eq!(
            HealthState::Degraded.worst(HealthState::Down),
            HealthState::Down
        );
        assert_eq!(HealthState::Down.worst(HealthState::Ok), HealthState::Down);
    }

    #[test]
    fn module_profile_parses_all_canonical_slugs() {
        for (slug, expected) in [
            ("community", ModuleProfile::Community),
            ("map", ModuleProfile::Map),
            ("watch", ModuleProfile::Watch),
            ("compass", ModuleProfile::Compass),
            ("trio", ModuleProfile::Trio),
            ("bridge", ModuleProfile::Bridge),
        ] {
            assert_eq!(ModuleProfile::from_str_slug(slug), Some(expected));
            assert_eq!(expected.as_str(), slug);
        }
        assert_eq!(ModuleProfile::from_str_slug("unknown"), None);
    }
}
