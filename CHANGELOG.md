# Changelog — Trimtab-Library

Toutes les évolutions notables de **Trimtab-Library** sont consignées ici.

## [0.2.0] — 2026-12-30

### Sécurité & Ajouté — Durcissement OIDC *fail-closed* & support Machine User Zitadel
- **`trimtab-auth` (`crates/trimtab-auth/src/oidc.rs`)** :
  - **Refus strict *fail-closed*** (`OidcError::MissingRole`) lorsqu'un jeton OIDC valide ne porte aucun rôle reconnu (`human`, `agent`, `viewer`) : suppression définitive du repli implicite sur `ActorRole::Agent` (`extract_role_from_claims` retourne désormais `Option<ActorRole>`).
  - **Support Machine User Zitadel (`client_credentials`)** : lecture des claims qualifiés `urn:zitadel:iam:org:project:<audience>:roles` et `urn:zitadel:iam:org:projects:roles`, et résolution de secours via `userinfo_endpoint` (cache borné EROM à TTL court de 30 s, sans jamais élever un rôle déjà présent dans le JWT).
  - **Précédence explicite des rôles** : `human > agent > viewer`.

## [0.1.0] — 2026-12-21

### Ajouté — Socle initial (5 crates `Apache-2.0 OR MIT`)
- **`trimtab-core`** : `SecretString`, résolution prioritaire `<VAR>_FILE` puis `<VAR>`, comparaison en temps constant `ct_eq` sans `unsafe`, masquage `redact_secrets`, validation stricte de slugs `validate_slug`, horodatage UTC `jiff`, `HealthState` et `ModuleProfile`.
- **`trimtab-auth`** : `ActorRole` (`human`, `agent`, `viewer` lecture seule moindre privilège, `system`), `ActorContext` (scoping de session OIDC `{sub}:{sid}`), `OidcConfig` et `OidcVerifier` JWKS 100 % Rust pur (`rust_crypto`, cache TTL, rotation, enrichissement `userinfo`).
- **`trimtab-observability`** : encodeur Prometheus `0.0.4` (`PrometheusEncoder`), rapports de santé structurés (`HealthReport`, `ComponentHealth`) et `init_tracing`.
- **`trimtab-telemetry`** : tampon circulaire borné `EventRing`, `OperationalEvent` automatiquement purgé de tout secret et export NDJSON 100 % local.
- **`trimtab-ui-kit`** : design tokens CSS 0-CDN (Noir/Blanc/Or/Violet, sombre & clair), base accessible, en-têtes CSP durcis (`SECURITY_HEADERS`) et `etag_for_bytes`.
- **Gouvernance & CI** : double licence `Apache-2.0 OR MIT`, `#![forbid(unsafe_code)]`, `.cargo/audit.toml` (0 exception), `deny.toml` et workflow GitHub Actions (`fmt`, `clippy`, `test`, `cargo-audit`, `cargo-deny`).
