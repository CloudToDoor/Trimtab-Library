# Trimtab-Library

<p>
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/version-v0.3.0-8B5CF6?style=flat-square&labelColor=0B0B0D" alt="Version v0.3.0"></a>
  <a href="https://github.com/CloudToDoor/Trimtab-Library/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/CloudToDoor/Trimtab-Library/ci.yml?branch=main&style=flat-square&label=CI&labelColor=0B0B0D" alt="État de la CI"></a>
  <img src="https://img.shields.io/badge/Rust-unsafe%20interdit-E2BC63?style=flat-square&logo=rust&logoColor=white&labelColor=0B0B0D" alt="Rust, unsafe interdit">
  <img src="https://img.shields.io/badge/crates-6%20modules%20purs%20Rust-8B5CF6?style=flat-square&labelColor=0B0B0D" alt="6 crates purs Rust">
  <a href="LICENSE-APACHE"><img src="https://img.shields.io/badge/licence-Apache--2.0%20OR%20MIT-E2BC63?style=flat-square&labelColor=0B0B0D" alt="Apache-2.0 OR MIT"></a>
  <a href="https://cloudtodoor.fr"><img src="https://img.shields.io/badge/par-CloudToDoor.fr-FFFFFF?style=flat-square&labelColor=0B0B0D" alt="Par CloudToDoor"></a>
</p>

> **Socle technique Rust commun, sobre et Zero Trust** de la famille **Trimtab** — conçu selon le principe **« Write Once, Run in Both »** pour éliminer toute duplication entre [`Trimtab-Community`](https://github.com/CloudToDoor/Trimtab-Community), `Trimtab-Enterprise` et `Trimtab-Bridge`, et publié sous double licence permissive **`Apache-2.0 OR MIT`**.

---

## Rôle dans l'écosystème CloudToDoor

```mermaid
flowchart TB
    subgraph LIB["CloudToDoor/Trimtab-Library v0.3.0 (PUBLIC · Apache-2.0 OR MIT)"]
        direction LR
        CORE["trimtab-core\nSecrets *_FILE · ct_eq · redact · slugs"]
        AUTH["trimtab-auth\nOIDC/JWKS fail-closed · PKCE · RBAC"]
        RET["trimtab-retrieval\nChunking · Frontmatter · RRF · Citations · Evals"]
        OBS["trimtab-observability\nPrometheus 0.0.4 · HealthReport"]
        TEL["trimtab-telemetry\nEventRing borné · 0 réseau"]
        UI["trimtab-ui-kit\nApple HIG 0-CDN · CSP · ETag"]
    end

    COM["Trimtab-Community v1.20.0\nPUBLIC · PolyForm Noncommercial 1.0.0\nProtocole · AST · FTS5+RRF · 52 outils MCP"]
    ENT["Trimtab-Enterprise v0.5.0\nPRIVATE · CloudToDoor\nMap · Watch · Compass · PQC · Company Brain"]
    BRG["Trimtab-Bridge v0.3.0\nPRIVATE · CloudToDoor\nControl Plane Flotte PQC"]

    RET --> COM
    CORE --> ENT
    AUTH --> ENT
    RET --> ENT
    OBS --> ENT
    TEL --> ENT
    UI --> ENT
    CORE --> BRG
    OBS --> BRG
```

---

## Catalogue des 6 crates

| Crate | Rôle | Garanties & primitives clés |
|---|---|---|
| [`trimtab-core`](crates/trimtab-core) | Primitives Zero Trust & sobriété | Résolution de secrets `<VAR>_FILE` prioritaire (`SecretString` masqué en `Debug`/`Display`), comparaison en temps constant `ct_eq` (HMAC-SHA256 + `getrandom`), masquage défensif `redact_secrets`, validation stricte de slugs anti-traversal (`validate_slug`), horodatage UTC `jiff`, `HealthState` & `ModuleProfile` |
| [`trimtab-auth`](crates/trimtab-auth) | Authentification OIDC/JWKS & RBAC | `OidcVerifier` 100 % Rust pur (`rust_crypto`), découverte `.well-known` sans redirection, cache JWKS TTL + rotation, liste blanche asymétrique (`RS*`/`PS*`/`ES*`/`EdDSA`), mode ***fail-closed* strict** (`OidcError::MissingRole`), claims Zitadel qualifiés + secours `userinfo` borné (TTL 30 s, sans élévation), précédence `human > agent > viewer`, découverte PKCE S256 (`OidcPublicEndpoints`) et scoping session `{sub}:{sid}` |
| [`trimtab-retrieval`](crates/trimtab-retrieval) | Context Engineering & Retrieval v2 | Chunker Markdown glissant sans perte (`start_line..=end_line`, `section_path`, respect des blocs de code clôturés), parseur frontmatter YAML minimal & pondération d'autorité (`active` / `draft` / `superseded` / `archived`, hiérarchie `04-Decisions/` > `07-Sujets/`), tokeniseur d'identifiants (`P-017`, `D027`, `snake_case`, `camelCase`) & constructeur `FTS5 MATCH` sûr, fusion déterministe **Reciprocal Rank Fusion (RRF)**, citations canoniques `EvidenceCitation` (`canonical_sha256` signable PQC) / `KnowledgeTimeline`, et métriques d'évaluation (`Recall@k`, `MRR`, `NDCG@k`, `forbidden_hit_rate`) |
| [`trimtab-observability`](crates/trimtab-observability) | Observabilité légère | Encodeur natif Prometheus `text/plain; version=0.0.4` (zéro crate lourde), échappement conforme des labels, `HealthReport` / `ComponentHealth` normalisés, initialisation `tracing` |
| [`trimtab-telemetry`](crates/trimtab-telemetry) | Télémétrie locale opt-in | Tampon circulaire borné `EventRing` (empreinte mémoire constante, **zéro appel réseau sortant**), masquage automatique des secrets avant rétention, export NDJSON |
| [`trimtab-ui-kit`](crates/trimtab-ui-kit) | Socle UI Apple HIG 0-CDN | Design tokens CSS Noir/Blanc/Or/Violet (sombre & clair), primitives accessibles, en-têtes CSP durcis (`SECURITY_HEADERS`, `DEFAULT_CSP`), calcul ETag SHA-256 déterministe |

---

## Intégration rapide (Cargo)

Épinglez toujours un **tag Git annoté** (et verrouillez `Cargo.lock` avec `--locked`) :

```toml
[dependencies]
trimtab-core      = { git = "https://github.com/CloudToDoor/Trimtab-Library", tag = "v0.3.0" }
trimtab-auth      = { git = "https://github.com/CloudToDoor/Trimtab-Library", tag = "v0.3.0" }
trimtab-retrieval = { git = "https://github.com/CloudToDoor/Trimtab-Library", tag = "v0.3.0" }
```

### Exemple — Découpage sans perte, autorité & fusion RRF (`trimtab-retrieval`)

```rust
use trimtab_retrieval::{
    chunk_markdown, compute_authority_weight, parse_frontmatter, reciprocal_rank_fusion,
    ChunkConfig, RankedItem, RrfConfig,
};

let parsed = parse_frontmatter(raw_markdown);
let authority = compute_authority_weight("04-Decisions/Registre.md", &parsed.meta);
let chunks = chunk_markdown(parsed.body, parsed.meta.body_start_line, &ChunkConfig::default());

// Fusion parallèle FTS5/BM25 + Qdrant cosinus avec pondération d'autorité
let fused = reciprocal_rank_fusion(
    &[RankedItem { id: "P-017".into(), score: 9.4, authority_weight: authority }],
    &[RankedItem { id: "P-071".into(), score: 0.91, authority_weight: 1.0 }],
    &RrfConfig::default(),
);
```

### Exemple — Résolution de secret `*_FILE` (`trimtab-core`)

```rust
use trimtab_core::resolve_secret;

// Lit `MY_API_TOKEN_FILE` (Docker secrets / OpenBao) en priorité, sinon `MY_API_TOKEN`.
// `SecretString` ne divulgue jamais sa valeur en `Debug` ni en `Display`.
if let Some(secret) = resolve_secret("MY_API_TOKEN")? {
    let _header = format!("Bearer {}", secret.expose_secret());
}
```

---

## Normes d'ingénierie & sécurité

- **Sûreté mémoire absolue** : `#![forbid(unsafe_code)]` et `warnings = "deny"` sur 100 % du workspace.
- **Zéro panique en production** : `unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented`, `dbg_macro`, `indexing_slicing`, `clone_on_ref_ptr`, `redundant_clone`, `needless_collect`, `large_futures` tous en **`deny`** hors `#[cfg(test)]`.
- **Chaîne d'approvisionnement auditée** : CI hebdomadaire + sur chaque PR exécutant `cargo audit --deny unmaintained --deny unsound` (**zéro exception** dans `.cargo/audit.toml`) et `cargo deny check` (`deny.toml`).
- **Sobriété & souveraineté** : zéro dépendance C requise, zéro CDN, zéro télémétrie sortante, MSRV `Rust 1.89`.

---

## Vérification locale

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

---

## Licence & écosystème

Ce dépôt est publié sous double licence permissive, au choix de l'utilisateur :

- **Apache License, Version 2.0** ([`LICENSE-APACHE`](LICENSE-APACHE))
- **MIT License** ([`LICENSE-MIT`](LICENSE-MIT))

Conçu et maintenu par **[Thibaut CHOPPY](https://github.com/ThibautChoppy)** dans le cadre de **[CloudToDoor](https://cloudtodoor.fr)**.
Pour signaler une vulnérabilité de sécurité, consultez [`SECURITY.md`](SECURITY.md) (ne pas ouvrir d'issue publique).
