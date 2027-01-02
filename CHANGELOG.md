# Changelog — Trimtab-Library

Toutes les évolutions notables de **Trimtab-Library** sont consignées ici.

## [0.3.0] — 2027-01-02

### Ajouté — Nouveau crate `trimtab-retrieval` (Context Engineering & Retrieval v2, D029)
- **`trimtab-retrieval` (`crates/trimtab-retrieval/`, `Apache-2.0 OR MIT`, `#![forbid(unsafe_code)]`, 0 nouvelle dépendance)** :
  - **`frontmatter`** : parseur YAML minimal zéro-dépendance (`type`, `status`, `updated`, `updated_at`, `decision`, `supersedes`, `superseded_by`, `tags`) et calcul déterministe du poids d'autorité documentaire (`compute_authority_weight`).
  - **`chunker`** : découpage Markdown par sections avec sous-chunks glissants sans perte (`max_chars`, `overlap_chars`), respect des blocs de code clôturés, conservation des bornes `start_line..=end_line` et de la hiérarchie `section_path`.
  - **`tokenizer`** : tokeniseur d'identifiants techniques (`snake_case`, `camelCase`, `P-017`, `D027`, `TRIMTAB_*`) et constructeur de requêtes `FTS5 MATCH` sûr (`build_fts5_match_query`).
  - **`rrf`** : fusion déterministe *Reciprocal Rank Fusion* (`reciprocal_rank_fusion`) lexical (BM25/FTS5) + vectoriel (cosinus) avec pondération d'autorité.
  - **`evidence`** : modèle canonique de preuve/citation (`EvidenceCitation::canonical_sha256`) signable en PQC hybride et structure `KnowledgeTimeline` / `TimelineStep`.
  - **`eval`** : métriques d'évaluation retrieval (`evaluate_ranking`, `aggregate_eval_metrics` : `Recall@k`, `MRR`, `NDCG@k`, `forbidden_hit_rate`).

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
