//! # `trimtab-telemetry`
//!
//! Collecte d'événements opérationnels **locale, bornée, opt-in et fail-closed** :
//! - Zéro appel réseau sortant par défaut (compatible *air-gapped*).
//! - Masquage systématique des secrets (`trimtab_core::redact_secrets`) avant toute rétention.
//! - Tampon circulaire borné (`EventRing`) empêchant toute fuite mémoire sur matériel contraint (D015).

#![forbid(unsafe_code)]

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};
use trimtab_core::{now_utc_iso, redact_secrets};

/// Niveau de sévérité normalisé d'un événement opérationnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventSeverity {
    Info,
    Warn,
    Error,
    Critical,
}

/// Événement opérationnel structuré (toujours purgé de tout secret).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationalEvent {
    pub timestamp: String,
    pub source: String,
    pub kind: String,
    pub severity: EventSeverity,
    pub message: String,
}

impl OperationalEvent {
    /// Crée un événement horodaté en UTC en masquant automatiquement tout secret potentiel.
    pub fn new(
        source: impl Into<String>,
        kind: impl Into<String>,
        severity: EventSeverity,
        message: &str,
    ) -> Self {
        Self {
            timestamp: now_utc_iso(),
            source: source.into(),
            kind: kind.into(),
            severity,
            message: redact_secrets(message),
        }
    }
}

/// Tampon circulaire borné en mémoire (0 croissance non bornée, D015).
#[derive(Debug, Clone)]
pub struct EventRing {
    capacity: usize,
    items: VecDeque<OperationalEvent>,
}

impl EventRing {
    /// Crée un tampon circulaire de capacité maximale `capacity` (minimum 1).
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            items: VecDeque::with_capacity(cap.min(1024)),
        }
    }

    pub fn push(&mut self, event: OperationalEvent) {
        if self.items.len() >= self.capacity {
            let _ = self.items.pop_front();
        }
        self.items.push_back(event);
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Retourne les événements les plus récents en premier, bornés à `limit`.
    pub fn recent(&self, limit: usize) -> Vec<OperationalEvent> {
        self.items.iter().rev().take(limit).cloned().collect()
    }

    /// Exporte le tampon courant au format NDJSON (une ligne JSON par événement).
    pub fn to_ndjson(&self) -> String {
        let mut out = String::new();
        for ev in &self.items {
            if let Ok(line) = serde_json::to_string(ev) {
                out.push_str(&line);
                out.push('\n');
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::{EventRing, EventSeverity, OperationalEvent};

    #[test]
    fn redacts_secrets_and_enforces_ring_capacity() {
        let mut ring = EventRing::new(2);
        ring.push(OperationalEvent::new(
            "watch",
            "probe",
            EventSeverity::Info,
            "ok 1",
        ));
        ring.push(OperationalEvent::new(
            "watch",
            "auth",
            EventSeverity::Warn,
            "echec Bearer eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlMTIzNDU",
        ));
        ring.push(OperationalEvent::new(
            "compass",
            "drift",
            EventSeverity::Critical,
            "derive detectee",
        ));

        assert_eq!(ring.len(), 2);
        let latest = ring.recent(10);
        assert_eq!(latest.len(), 2);
        assert_eq!(latest[0].kind, "drift");
        assert_eq!(latest[1].kind, "auth");
        assert!(!latest[1].message.contains("eyJhbGciOiJFZERTQSJ9"));
        assert!(latest[1].message.contains("[REDACTED]"));

        let ndjson = ring.to_ndjson();
        assert_eq!(ndjson.lines().count(), 2);
    }
}
