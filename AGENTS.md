# Consignes agents — `CloudToDoor/Trimtab-Library`

- Dépôt **PUBLIC** sous double licence **`Apache-2.0 OR MIT`** : aucune donnée interne, aucune adresse IP privée, aucun secret et aucun code propriétaire Enterprise/Bridge.
- Norme Rust stricte : `#![forbid(unsafe_code)]`, `warnings = "deny"`, zéro `unwrap()` / `expect()` / `panic!()` / `indexing_slicing` hors `#[cfg(test)]`.
- Avant tout commit : `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`.
- Gouvernance vivante assurée par le serveur MCP `trimtab` (`project_id: "trimtab"`).
