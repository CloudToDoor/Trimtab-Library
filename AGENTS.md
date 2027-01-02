# Consignes agents — `CloudToDoor/Trimtab-Library`

- **Gouvernance vivante** : pilotée par le serveur MCP `trimtab` (`project_id: "trimtab"`). Appliquer le rituel **Tour 0** (`list_tasks`, `list_inbox`, `list_open_waits`, état Git, `claim_task`, `get_task_context`) avant toute modification.
- **Étanchéité publique (D026 / D028 / D029)** : dépôt **PUBLIC** sous double licence **`Apache-2.0 OR MIT`**. Aucune donnée interne, aucune adresse IP privée, aucun secret et aucun code propriétaire `Trimtab-Enterprise` ou `Trimtab-Bridge`. Toute logique générique partagée entre `Trimtab-Community` et `Trimtab-Enterprise` doit vivre ici (zéro duplication).
- **Norme Rust stricte** : `#![forbid(unsafe_code)]`, `warnings = "deny"`, zéro `unwrap()` / `expect()` / `panic!()` / `indexing_slicing` / `redundant_clone` hors `#[cfg(test)]`, zéro dépendance C et zéro exception `cargo-audit` / `cargo-deny`.
- **Vérification obligatoire avant commit / PR** :
  ```bash
  cargo fmt --all --check
  cargo clippy --workspace --all-targets --locked -- -D warnings
  cargo test --workspace --locked
  ```
- **Livraison & validation humaine** : travailler sur branche dédiée, ouvrir une PR verte en CI, puis ouvrir une `user_wait` bloquante (`kind: validation`) avant toute fusion sur `main` ou publication de tag. Synchroniser `README.md`, `CHANGELOG.md` et `SECURITY.md` à chaque release.
