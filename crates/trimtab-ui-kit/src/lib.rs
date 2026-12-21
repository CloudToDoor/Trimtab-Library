//! # `trimtab-ui-kit`
//!
//! Socle graphique **0-CDN** partagé par les interfaces web embarquées de la famille Trimtab
//! (palette **Noir / Blanc / Or / Violet**, thèmes sombre/clair, accessibilité AA,
//! en-têtes CSP durcis et calcul d'ETag SHA-256).

#![forbid(unsafe_code)]

use sha2::{Digest, Sha256};

/// Feuille de tokens CSS canonique (thèmes sombre & clair, OKLCH progressif, 0 CDN).
pub const TOKENS_CSS: &str = include_str!("../assets/tokens.css");

/// Feuille de composants de base (reset, boutons, badges, cartes, tableaux, a11y).
pub const BASE_CSS: &str = include_str!("../assets/base.css");

/// Politique Content-Security-Policy stricte par défaut (zéro script inline, zéro CDN).
pub const DEFAULT_CSP: &str =
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'";

/// En-têtes de sécurité HTTP canoniques pour toute interface web embarquée Trimtab.
pub const SECURITY_HEADERS: &[(&str, &str)] = &[
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "DENY"),
    ("referrer-policy", "no-referrer"),
    ("content-security-policy", DEFAULT_CSP),
];

/// Calcule un ETag fort (`"<16 octets SHA-256 hex>"`) déterministe pour un asset statique embarqué.
pub fn etag_for_bytes(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let prefix = digest.as_slice().get(..16).unwrap_or(digest.as_slice());
    format!("\"{}\"", hex::encode(prefix))
}

#[cfg(test)]
mod tests {
    use super::{etag_for_bytes, BASE_CSS, DEFAULT_CSP, SECURITY_HEADERS, TOKENS_CSS};

    #[test]
    fn embedded_css_has_zero_external_cdn_and_valid_security_headers() {
        assert!(TOKENS_CSS.contains("--gold-400"));
        assert!(TOKENS_CSS.contains("[data-theme=\"light\"]"));
        assert!(BASE_CSS.contains("focus-visible"));
        for css in [TOKENS_CSS, BASE_CSS] {
            assert!(!css.contains("https://cdn"));
            assert!(!css.contains("fonts.googleapis.com"));
        }
        assert!(DEFAULT_CSP.contains("script-src 'self'"));
        assert!(DEFAULT_CSP.contains("frame-ancestors 'none'"));
        assert_eq!(SECURITY_HEADERS.len(), 4);

        let e1 = etag_for_bytes(TOKENS_CSS.as_bytes());
        let e2 = etag_for_bytes(TOKENS_CSS.as_bytes());
        assert_eq!(e1, e2);
        assert!(e1.starts_with('"') && e1.ends_with('"'));
    }
}
