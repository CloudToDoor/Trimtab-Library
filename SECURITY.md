# Politique de sécurité — Trimtab-Library

## Versions supportées

Les correctifs de sécurité sont publiés sur la branche principale (`main`) et la dernière série mineure publiée :

| Version | Support sécurité |
|---|---|
| `0.3.x` | Oui |
| `< 0.3.0` | Non |

## Garanties de conception

- **100 % Rust pur sans `unsafe`** (`#![forbid(unsafe_code)]`, `warnings = "deny"`), zéro dépendance C.
- **Authentification OIDC *fail-closed* (`trimtab-auth`)** : liste blanche stricte d'algorithmes asymétriques (`RS*`/`PS*`/`ES*`/`EdDSA`), rejet systématique d'un jeton sans rôle reconnu (`OidcError::MissingRole`), pas de redirection HTTP sur `.well-known` / JWKS, cache `userinfo` borné à TTL court (30 s) sans élévation de privilèges.
- **Secrets & primitives défensives (`trimtab-core`)** : résolution `<VAR>_FILE` prioritaire, `SecretString` masqué en `Debug`/`Display`, comparaison temps constant `ct_eq` (HMAC-SHA256 + clé éphémère CSPRNG) et `redact_secrets`.
- **Supply chain vérifiée** : `cargo audit --deny unmaintained --deny unsound` (**zéro exception** dans `.cargo/audit.toml`) et `cargo deny` exécutés à chaque PR et en revue hebdomadaire.

## Signaler une vulnérabilité

**Merci de ne jamais ouvrir d'issue publique** pour signaler une vulnérabilité de sécurité (notamment sur la validation OIDC/JWKS, la séparation des rôles `human`/`agent`/`viewer`, la comparaison en temps constant, le masquage de secrets ou l'injection de requêtes FTS5).

Utilisez le canal privé **Security → Advisories → Report a vulnerability** sur :
`https://github.com/CloudToDoor/Trimtab-Library/security/advisories/new`
