//! Masquage défensif des secrets (Bearer, JWT, PEM, URL avec identifiants, clés API)
//! dans les journaux, diagnostics et événements opérationnels.

const REDACTED: &str = "[REDACTED]";

const PROVIDER_PREFIXES: &[&str] = &[
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "hvs.",
    "s.",
    "sk-ant-",
    "sk-proj-",
    "sk-",
    "scw-",
    "AIza",
];

const SENSITIVE_KV_KEYS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "api-key",
    "access_token",
    "refresh_token",
    "client_secret",
    "private_key",
    "authorization",
];

/// Masque les motifs sensibles reconnus dans un texte libre sans jamais paniquer sur l'UTF-8.
pub fn redact_secrets(input: &str) -> String {
    let without_pem = redact_pem_blocks(input);
    let without_urls = redact_url_credentials(&without_pem);
    let mut out = String::with_capacity(without_urls.len());
    for (idx, line) in without_urls.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(&redact_line(line));
    }
    out
}

fn redact_pem_blocks(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("-----BEGIN ") {
        if let Some(prefix) = rest.get(..start) {
            out.push_str(prefix);
        }
        let after_start = rest.get(start..).unwrap_or("");
        if let Some(end_marker_pos) = after_start.find("-----END ") {
            let after_end = after_start.get(end_marker_pos..).unwrap_or("");
            let end_len = after_end
                .find("-----")
                .and_then(|first_dashes| {
                    let tail = after_end.get(first_dashes + 5..)?;
                    let second_dashes = tail.find("-----")?;
                    Some(first_dashes + 5 + second_dashes + 5)
                })
                .unwrap_or(after_end.len());
            out.push_str("[REDACTED_PEM_BLOCK]");
            rest = after_start.get(end_marker_pos + end_len..).unwrap_or("");
        } else {
            out.push_str("[REDACTED_PEM_BLOCK]");
            rest = "";
        }
    }
    out.push_str(rest);
    out
}

fn redact_url_credentials(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(scheme_pos) = rest.find("://") {
        let split_at = scheme_pos + 3;
        if let Some(head) = rest.get(..split_at) {
            out.push_str(head);
        }
        let after = rest.get(split_at..).unwrap_or("");
        let authority_end = after
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | ')'))
            .unwrap_or(after.len());
        let authority = after.get(..authority_end).unwrap_or("");
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str(REDACTED);
            if let Some(host) = authority.get(at_pos..) {
                out.push_str(host);
            }
        } else {
            out.push_str(authority);
        }
        rest = after.get(authority_end..).unwrap_or("");
    }
    out.push_str(rest);
    out
}

fn redact_line(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    if lower.trim_start().starts_with("authorization:")
        || lower.trim_start().starts_with("cookie:")
        || lower.trim_start().starts_with("set-cookie:")
    {
        if let Some(colon) = line.find(':') {
            let header = line.get(..=colon).unwrap_or("");
            return format!("{header} {REDACTED}");
        }
    }

    let mut tokens: Vec<String> = Vec::new();
    let mut skip_next_as_bearer = false;
    for tok in line.split_whitespace() {
        if skip_next_as_bearer {
            skip_next_as_bearer = false;
            tokens.push(REDACTED.to_string());
            continue;
        }
        if tok.eq_ignore_ascii_case("bearer") || tok.eq_ignore_ascii_case("basic") {
            skip_next_as_bearer = true;
            tokens.push(tok.to_string());
            continue;
        }
        tokens.push(redact_token(tok));
    }
    tokens.join(" ")
}

fn redact_token(tok: &str) -> String {
    if is_jwt_like(tok) || has_provider_prefix(tok) {
        return REDACTED.to_string();
    }
    for sep in ['=', ':'] {
        if let Some((k, v)) = tok.split_once(sep) {
            let clean_key = k
                .trim_matches(|c: char| matches!(c, '"' | '\'' | '{' | ',' | '-'))
                .to_ascii_lowercase();
            let clean_val = v.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | '}'));
            if !clean_val.is_empty()
                && SENSITIVE_KV_KEYS
                    .iter()
                    .any(|needle| clean_key == *needle || clean_key.ends_with(needle))
            {
                return format!("{k}{sep}{REDACTED}");
            }
        }
    }
    tok.to_string()
}

fn has_provider_prefix(tok: &str) -> bool {
    let trimmed = tok.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | ')' | '}'));
    PROVIDER_PREFIXES
        .iter()
        .any(|prefix| trimmed.starts_with(prefix) && trimmed.len() >= prefix.len() + 8)
}

fn is_jwt_like(tok: &str) -> bool {
    let trimmed = tok.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | ')' | '}'));
    let mut parts = trimmed.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    h.len() >= 10
        && p.len() >= 10
        && s.len() >= 10
        && [h, p, s].iter().all(|seg| {
            seg.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

#[cfg(test)]
mod tests {
    use super::redact_secrets;

    #[test]
    fn redacts_bearer_jwt_pem_url_creds_and_provider_tokens() {
        let sample = concat!(
            "Authorization: Bearer eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlMTIzNDU\n",
            "git clone https://alice:superpass@git.example.com/org/repo.git\n",
            "ghp_1234567890abcdef1234567890 api_key=mysecret123\n",
            "-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG\n-----END PRIVATE KEY-----\n",
            "ligne normale conservee"
        );
        let out = redact_secrets(sample);
        assert!(!out.contains("eyJhbGciOiJFZERTQSJ9"));
        assert!(!out.contains("superpass"));
        assert!(!out.contains("ghp_1234567890"));
        assert!(!out.contains("mysecret123"));
        assert!(!out.contains("MIIBVQIBADANBgkqhkiG"));
        assert!(out.contains("https://[REDACTED]@git.example.com/org/repo.git"));
        assert!(out.contains("[REDACTED_PEM_BLOCK]"));
        assert!(out.contains("ligne normale conservee"));
    }
}
