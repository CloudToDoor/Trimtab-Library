//! # `trimtab-observability`
//!
//! Encodeur Prometheus `text/plain; version=0.0.4` sans dépendance lourde,
//! rapports de santé normalisés (`/healthz`) et initialisation `tracing` (D015).

#![forbid(unsafe_code)]

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use tracing_subscriber::EnvFilter;
use trimtab_core::{now_utc_iso, HealthState};

/// Content-Type canonique d'exposition Prometheus 0.0.4.
pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Échappe une valeur de label selon la grammaire Prometheus (`\`, `"`, `\n`).
pub fn escape_prometheus_label(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
    out
}

/// Constructeur léger de texte Prometheus `0.0.4` sans allocation superflue.
#[derive(Debug, Default, Clone)]
pub struct PrometheusEncoder {
    buf: String,
}

impl PrometheusEncoder {
    pub fn new() -> Self {
        Self {
            buf: String::with_capacity(1024),
        }
    }

    pub fn header(&mut self, name: &str, kind: &str, help: &str) {
        let _ = writeln!(self.buf, "# HELP {name} {help}");
        let _ = writeln!(self.buf, "# TYPE {name} {kind}");
    }

    pub fn sample_u64(&mut self, name: &str, labels: &[(&str, &str)], value: u64) {
        self.write_labels(name, labels);
        let _ = writeln!(self.buf, " {value}");
    }

    pub fn sample_f64(&mut self, name: &str, labels: &[(&str, &str)], value: f64) {
        if !value.is_finite() {
            return;
        }
        self.write_labels(name, labels);
        let _ = writeln!(self.buf, " {value:.6}");
    }

    fn write_labels(&mut self, name: &str, labels: &[(&str, &str)]) {
        self.buf.push_str(name);
        if !labels.is_empty() {
            self.buf.push('{');
            for (idx, (k, v)) in labels.iter().enumerate() {
                if idx > 0 {
                    self.buf.push(',');
                }
                let escaped = escape_prometheus_label(v);
                let _ = write!(self.buf, "{k}=\"{escaped}\"");
            }
            self.buf.push('}');
        }
    }

    pub fn finish(self) -> String {
        self.buf
    }
}

/// État de santé d'un sous-composant (SQLite, Qdrant, sonde Watch, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentHealth {
    pub name: String,
    pub status: HealthState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Rapport JSON canonique de sonde `/healthz` partagé par tous les binaires Trimtab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthReport {
    pub service: String,
    pub version: String,
    pub status: HealthState,
    pub checked_at: String,
    pub components: Vec<ComponentHealth>,
}

impl HealthReport {
    pub fn build(
        service: impl Into<String>,
        version: impl Into<String>,
        components: Vec<ComponentHealth>,
    ) -> Self {
        let status = components
            .iter()
            .fold(HealthState::Ok, |acc, c| acc.worst(c.status));
        Self {
            service: service.into(),
            version: version.into(),
            status,
            checked_at: now_utc_iso(),
            components,
        }
    }
}

/// Initialise `tracing_subscriber` avec filtre `RUST_LOG` et valeur par défaut fournie.
/// Idempotent : ignore l'erreur si un subscriber global est déjà actif.
pub fn init_tracing(default_filter: &str) {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_filter));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
}

#[cfg(test)]
mod tests {
    use trimtab_core::HealthState;

    use super::{escape_prometheus_label, ComponentHealth, HealthReport, PrometheusEncoder};

    #[test]
    fn encodes_prometheus_metrics_with_escaped_labels() {
        let mut enc = PrometheusEncoder::new();
        enc.header("trimtab_targets_up", "gauge", "Cibles joignables");
        enc.sample_u64("trimtab_targets_up", &[("env", "prod\"eu\\1\nx")], 1);
        enc.sample_f64("trimtab_probe_latency_seconds", &[("id", "web")], 0.042);
        let text = enc.finish();
        assert!(text.contains("# HELP trimtab_targets_up Cibles joignables"));
        assert!(text.contains("trimtab_targets_up{env=\"prod\\\"eu\\\\1\\nx\"} 1"));
        assert!(text.contains("trimtab_probe_latency_seconds{id=\"web\"} 0.042000"));
        assert_eq!(escape_prometheus_label("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }

    #[test]
    fn health_report_aggregates_worst_component_status() {
        let rep = HealthReport::build(
            "trimtab-watch",
            "0.1.0",
            vec![
                ComponentHealth {
                    name: "sqlite".to_string(),
                    status: HealthState::Ok,
                    detail: None,
                },
                ComponentHealth {
                    name: "probe-eu".to_string(),
                    status: HealthState::Degraded,
                    detail: Some("latence élevée".to_string()),
                },
            ],
        );
        assert_eq!(rep.status, HealthState::Degraded);
        assert_eq!(rep.components.len(), 2);
    }
}
