//! Utilitaires d'horodatage UTC RFC 3339 basés sur `jiff` (zéro dépendance C).

/// Retourne l'horodatage UTC courant au format ISO 8601 / RFC 3339 (ex. `2026-12-21T15:30:00Z`).
pub fn now_utc_iso() -> String {
    jiff::Timestamp::now().to_string()
}

/// Retourne l'horodatage Unix courant en secondes (borné à `>= 0`).
pub fn now_unix_secs() -> u64 {
    u64::try_from(jiff::Timestamp::now().as_second()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::{now_unix_secs, now_utc_iso};

    #[test]
    fn produces_valid_utc_timestamp() {
        let iso = now_utc_iso();
        assert!(iso.ends_with('Z'));
        assert!(iso.contains('T'));
        assert!(now_unix_secs() > 1_700_000_000);
    }
}
