//! Tokenisation d'identifiants techniques et construction sûre de requêtes SQLite FTS5 (D029).
//!
//! Préserve les codes exacts (`P-017`, `D027`, `TRIMTAB_OIDC_VIEWER_ROLE`, `trimtab-T-0043`)
//! tout en décomposant `snake_case`, `camelCase` et chemins qualifiés (`::`, `/`, `.`) pour
//! améliorer le rappel lexical BM25.

use std::collections::BTreeSet;

/// Extrait les tokens normalisés d'un texte technique ou documentaire en conservant :
/// - les identifiants composés exacts en minuscules (`p-017`, `d027`, `trimtab-t-0043`, `verify_token`),
/// - leurs sous-tokens `snake_case` / `camelCase` / `PascalCase`.
pub fn tokenize_identifiers(text: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();

    for raw in text.split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-') {
        let cleaned = raw.trim_matches(|c: char| c == '_' || c == '-');
        if cleaned.len() < 2 {
            continue;
        }
        let lower_full = cleaned.to_ascii_lowercase();
        if seen.insert(lower_full.clone()) {
            out.push(lower_full);
        }

        // Sous-tokens sur `_` et `-` ainsi que transitions camelCase.
        for seg in cleaned.split(['_', '-']) {
            if seg.len() < 2 {
                continue;
            }
            for sub in split_camel_case(seg) {
                let low = sub.to_ascii_lowercase();
                if low.len() >= 2 && seen.insert(low.clone()) {
                    out.push(low);
                }
            }
        }
    }

    out
}

/// Extrait jusqu'à `max_terms` termes utiles d'une requête utilisateur (hors mots vides courants).
pub fn tokenize_query_terms(query: &str, max_terms: usize) -> Vec<String> {
    const STOP_WORDS: &[&str] = &[
        "avec", "dans", "pour", "sans", "plus", "cette", "tout", "tous", "une", "des", "les",
        "sur", "par", "est", "sont", "qui", "que", "aux", "from", "with", "that", "this", "into",
        "when", "the", "and", "for", "are", "was", "not",
    ];

    let cap = max_terms.clamp(1, 24);
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();

    for raw in query.split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-') {
        let cleaned = raw.trim_matches(|c: char| c == '_' || c == '-');
        if cleaned.len() < 2 {
            continue;
        }
        let lower = cleaned.to_ascii_lowercase();
        if STOP_WORDS.contains(&lower.as_str()) {
            continue;
        }
        if seen.insert(lower.clone()) {
            out.push(lower);
            if out.len() >= cap {
                break;
            }
        }
    }

    out
}

/// Construit une expression SQLite `FTS5 MATCH` sûre contre les erreurs de syntaxe et les
/// injections d'opérateurs FTS5 (`AND`, `OR`, `NOT`, `NEAR`, `:`, `*`, `^`, guillemets).
///
/// Les identifiants exacts contenant chiffres ou séparateurs (`P-017`, `D027`, `trimtab-T-0043`,
/// `verify_token`) sont encapsulés en phrases exactes `"..."` ; les mots simples utilisent une
/// correspondance préfixe contrôlée `"terme"*` lorsque leur longueur est >= 4.
/// Retourne `None` si la requête ne contient aucun terme exploitable.
pub fn build_fts5_match_query(raw_query: &str) -> Option<String> {
    let terms = tokenize_query_terms(raw_query, 10);
    if terms.is_empty() {
        return None;
    }

    let mut clauses = Vec::with_capacity(terms.len());
    for term in &terms {
        let escaped = term.replace('"', "\"\"");
        let is_exact_code =
            term.contains('-') || term.contains('_') || term.chars().any(|c| c.is_ascii_digit());
        if is_exact_code {
            clauses.push(format!("\"{escaped}\""));
        } else if term.chars().count() >= 4 {
            clauses.push(format!("\"{escaped}\"*"));
        } else {
            clauses.push(format!("\"{escaped}\""));
        }
    }

    Some(clauses.join(" OR "))
}

fn split_camel_case(segment: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut prev_lower = false;

    for ch in segment.chars() {
        if ch.is_uppercase() && prev_lower && !current.is_empty() {
            parts.push(current);
            current = String::new();
        }
        prev_lower = ch.is_lowercase() || ch.is_ascii_digit();
        current.push(ch);
    }
    if !current.is_empty() {
        parts.push(current);
    }
    parts
}

#[cfg(test)]
mod tests {
    use super::{build_fts5_match_query, tokenize_identifiers};

    #[test]
    fn preserves_exact_codes_and_splits_identifiers() {
        let toks = tokenize_identifiers("Pièce P-017 vs P-071 dans verifyTokenSignature");
        assert!(toks.contains(&"p-017".to_string()));
        assert!(toks.contains(&"p-071".to_string()));
        assert!(toks.contains(&"verifytokensignature".to_string()));
        assert!(toks.contains(&"verify".to_string()));
        assert!(toks.contains(&"token".to_string()));
        assert!(toks.contains(&"signature".to_string()));
    }

    #[test]
    fn builds_safe_fts5_query_escaping_operators() {
        let q = build_fts5_match_query("P-017 OR \"drop:table\" ^D027*").expect("fts5");
        assert!(q.contains("\"p-017\""));
        assert!(q.contains("\"d027\""));
        assert!(!q.contains('^'));
        assert!(!q.contains(':'));
    }
}
