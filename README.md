# Trimtab-Library

<p>
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/version-v0.3.0-8B5CF6?style=flat-square&labelColor=0B0B0D" alt="Version v0.3.0"></a>
  <a href="https://github.com/CloudToDoor/Trimtab-Library/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/CloudToDoor/Trimtab-Library/ci.yml?branch=main&style=flat-square&label=CI&labelColor=0B0B0D" alt="État de la CI"></a>
  <img src="https://img.shields.io/badge/Rust-unsafe%20interdit-E2BC63?style=flat-square&logo=rust&logoColor=white&labelColor=0B0B0D" alt="Rust, unsafe interdit">
  <a href="LICENSE-APACHE"><img src="https://img.shields.io/badge/licence-Apache--2.0%20OR%20MIT-E2BC63?style=flat-square&labelColor=0B0B0D" alt="Apache-2.0 OR MIT"></a>
  <a href="https://cloudtodoor.fr"><img src="https://img.shields.io/badge/par-CloudToDoor.fr-FFFFFF?style=flat-square&labelColor=0B0B0D" alt="Par CloudToDoor"></a>
</p>

**Socle technique Rust commun, sobre et Zero Trust** de la famille **Trimtab** ([`Trimtab-Community`](https://github.com/CloudToDoor/Trimtab-Community), `Trimtab-Enterprise`, `Trimtab-Bridge`), publié sous double licence permissive **`Apache-2.0 OR MIT`**.

## Architecture du workspace (6 crates)

| Crate | Rôle | Points clés |
|---|---|---|
| [`trimtab-core`](crates/trimtab-core) | Primitives communes Zero Trust | Secrets `<VAR>_FILE` prioritaires (`SecretString` masqué en `Debug`/`Display`), comparaison temps constant `ct_eq` (HMAC-SHA256 + `getrandom`), masquage défensif `redact_secrets`, validation stricte de slugs anti-traversal, horodatage UTC `jiff`, `HealthState` & `ModuleProfile` |
| [`trimtab-auth`](crates/trimtab-auth) | Authentification OIDC/JWKS & RBAC | Vérificateur `OidcVerifier` (100 % Rust pur `rust_crypto`, découverte `.well-known` sans redirection, cache JWKS TTL + rotation, liste blanche asymétrique `RS*/PS*/ES*/EdDSA`, mode *fail-closed* `OidcError::MissingRole`, claims Zitadel qualifiés + secours `userinfo` TTL 30 s), rôles `human > agent > viewer`, scoping de session OIDC `{sub}:{sid}` |
| [`trimtab-observability`](crates/trimtab-observability) | Observabilité & santé | Encodeur Prometheus `text/plain; version=0.0.4` sans dépendance lourde, échappement de labels, `HealthReport` / `ComponentHealth` normalisés, `init_tracing` |
| [`trimtab-telemetry`](crates/trimtab-telemetry) | Télémétrie locale opt-in | Tampon circulaire borné `EventRing` (zéro croissance mémoire non bornée, zéro appel réseau sortant), masquage automatique des secrets avant rétention, export NDJSON |
| [`trimtab-ui-kit`](crates/trimtab-ui-kit) | Socle UI Apple HIG 0-CDN | Design tokens CSS Noir/Blanc/Or/Violet (sombre & clair), composants de base accessibles, en-têtes CSP durcis (`SECURITY_HEADERS`), ETag SHA-256 déterministe |
| [`trimtab-retrieval`](crates/trimtab-retrieval) | Context Engineering & Retrieval v2 (D029) | Chunker Markdown glissant sans perte (`start_line..=end_line`, `section_path`), parseur frontmatter YAML & poids d'autorité (`active`/`draft`/`superseded`), tokeniseur d'identifiants & constructeur FTS5 sûr, fusion déterministe *Reciprocal Rank Fusion* (RRF), citations vérifiables `EvidenceCitation` (`canonical_sha256` signable PQC) / `KnowledgeTimeline` et métriques `Recall@k`/`MRR`/`NDCG@k` |

## Normes de qualité & sécurité

- `#![forbid(unsafe_code)]` et `warnings = "deny"` sur l'ensemble du workspace.
- Interdiction mécanique de `unwrap()`, `expect()`, `panic!()`, `todo!()`, `unimplemented!()`, `dbg!()` et des indexations paniquantes hors `#[cfg(test)]`.
- Audit continu `cargo audit` (zéro exception dans `.cargo/audit.toml`) et contrôle de licences/sources `cargo deny` (`deny.toml`).
- Zéro dépendance C requise, zéro CDN, zéro télémétrie sortante.

## Vérification locale

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

## Licence

Ce dépôt est publié sous double licence au choix :

- **Apache License, Version 2.0** ([`LICENSE-APACHE`](LICENSE-APACHE))
- **MIT License** ([`LICENSE-MIT`](LICENSE-MIT))

Conçu par [Thibaut CHOPPY](https://github.com/ThibautChoppy) dans le cadre de [CloudToDoor](https://cloudtodoor.fr).
