# Changelog — Trimtab-Library

Toutes les évolutions notables de **Trimtab-Library** sont consignées ici.

## [0.1.0] — 2026-12-21

### Ajouté — Socle initial (5 crates `Apache-2.0 OR MIT`)
- **`trimtab-core`** : `SecretString`, résolution prioritaire `<VAR>_FILE` puis `<VAR>`, comparaison en temps constant `ct_eq` sans `unsafe`, masquage `redact_secrets`, validation stricte de slugs `validate_slug`, horodatage UTC `jiff`, `HealthState` et `ModuleProfile`.
- **`trimtab-auth`** : `ActorRole` (`human`, `agent`, `viewer` lecture seule moindre privilège, `system`), `ActorContext` (scoping de session OIDC `{sub}:{sid}`), `OidcConfig` et `OidcVerifier` JWKS 100 % Rust pur (`rust_crypto`, cache TTL, rotation, enrichissement `userinfo`).
- **`trimtab-observability`** : encodeur Prometheus `0.0.4` (`PrometheusEncoder`), rapports de santé structurés (`HealthReport`, `ComponentHealth`) et `init_tracing`.
- **`trimtab-telemetry`** : tampon circulaire borné `EventRing`, `OperationalEvent` automatiquement purgé de tout secret et export NDJSON 100 % local.
- **`trimtab-ui-kit`** : design tokens CSS 0-CDN (Noir/Blanc/Or/Violet, sombre & clair), base accessible, en-têtes CSP durcis (`SECURITY_HEADERS`) et `etag_for_bytes`.
- **Gouvernance & CI** : double licence `Apache-2.0 OR MIT`, `#![forbid(unsafe_code)]`, `.cargo/audit.toml` (0 exception), `deny.toml` et workflow GitHub Actions (`fmt`, `clippy`, `test`, `cargo-audit`, `cargo-deny`).
