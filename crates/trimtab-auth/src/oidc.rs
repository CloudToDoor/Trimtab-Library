//! Validation cryptographique OIDC / JWKS native (compatible Zitadel, Keycloak et tout IdP OIDC).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use jsonwebtoken::jwk::{Jwk, JwkSet, KeyAlgorithm, PublicKeyUse};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use reqwest::{redirect::Policy, Client};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;
use tokio::sync::{Mutex, RwLock};

use crate::{ActorRole, OidcConfig};

const DEFAULT_JWKS_TTL: Duration = Duration::from_secs(300);
const DEFAULT_REFRESH_COOLDOWN: Duration = Duration::from_secs(10);
const HTTP_TIMEOUT: Duration = Duration::from_secs(5);
const USERINFO_HTTP_TIMEOUT: Duration = Duration::from_secs(2);
const USERINFO_CACHE_TTL: Duration = Duration::from_secs(600);
const USERINFO_ROLE_CACHE_TTL: Duration = Duration::from_secs(30);
const USERINFO_NEGATIVE_TTL: Duration = Duration::from_secs(30);
const MAX_USERINFO_CACHE_ENTRIES: usize = 64;
const JWT_LEEWAY_SECS: u64 = 30;

/// Identité vérifiée cryptographiquement à partir d'un jeton JWT OIDC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOidcIdentity {
    pub actor: String,
    pub role: ActorRole,
    pub session_id: Option<String>,
    pub subject: Option<String>,
    pub expires_at: Option<u64>,
    pub groups: Vec<String>,
}

#[derive(Debug, Error)]
pub enum OidcError {
    #[error("OIDC désactivé dans la configuration")]
    Disabled,
    #[error("en-tête Authorization Bearer manquant ou malformé")]
    MissingBearerToken,
    #[error("en-tête JWT invalide : {0}")]
    InvalidHeader(String),
    #[error("algorithme JWT non autorisé (seuls les algorithmes asymétriques JWKS sont acceptés)")]
    UnsupportedAlgorithm,
    #[error("configuration OIDC incomplète : {0}")]
    InvalidConfig(String),
    #[error("impossible de joindre le fournisseur OIDC : {0}")]
    Http(String),
    #[error("réponse de découverte OIDC ou JWKS invalide : {0}")]
    InvalidJwks(String),
    #[error("clé de signature JWKS introuvable pour le jeton")]
    KeyNotFound,
    #[error("jeton OIDC invalide ou expiré")]
    InvalidToken,
    #[error("aucun rôle OIDC reconnu (human, agent ou viewer) trouvé pour cette identité")]
    MissingRole,
}

/// Points de terminaison publics découverts via `.well-known/openid-configuration`.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct OidcPublicEndpoints {
    pub authorization_endpoint: Option<String>,
    pub token_endpoint: Option<String>,
    pub end_session_endpoint: Option<String>,
    pub userinfo_endpoint: Option<String>,
}

#[derive(Debug, Clone)]
struct CachedUserInfo {
    actor: Option<String>,
    role: Option<ActorRole>,
    groups: Vec<String>,
    fetched_at: Instant,
}

#[derive(Debug, Default)]
struct JwksCacheState {
    resolved_jwks_url: Option<String>,
    public_endpoints: Option<OidcPublicEndpoints>,
    jwks: Option<JwkSet>,
    fetched_at: Option<Instant>,
    last_refresh_attempt: Option<Instant>,
    userinfo_cache: HashMap<String, CachedUserInfo>,
}

/// Vérificateur JWT/JWKS partagé entre les handlers HTTP et MCP.
#[derive(Debug, Clone)]
pub struct OidcVerifier {
    config: Arc<OidcConfig>,
    http: Client,
    cache: Arc<RwLock<JwksCacheState>>,
    refresh_lock: Arc<Mutex<()>>,
    ttl: Duration,
    refresh_cooldown: Duration,
}

impl OidcVerifier {
    pub fn new(config: OidcConfig) -> Result<Self, OidcError> {
        let http = Client::builder()
            .timeout(HTTP_TIMEOUT)
            .redirect(Policy::none())
            .build()
            .map_err(|e| OidcError::Http(e.to_string()))?;
        Ok(Self {
            config: Arc::new(config),
            http,
            cache: Arc::new(RwLock::new(JwksCacheState::default())),
            refresh_lock: Arc::new(Mutex::new(())),
            ttl: DEFAULT_JWKS_TTL,
            refresh_cooldown: DEFAULT_REFRESH_COOLDOWN,
        })
    }

    pub fn with_refresh_cooldown(mut self, cooldown: Duration) -> Self {
        self.refresh_cooldown = cooldown;
        self
    }

    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    pub fn config(&self) -> &OidcConfig {
        &self.config
    }

    pub async fn discover_public_endpoints(&self) -> OidcPublicEndpoints {
        if !self.config.enabled {
            return OidcPublicEndpoints::default();
        }
        {
            let guard = self.cache.read().await;
            if let Some(ep) = &guard.public_endpoints {
                return ep.clone();
            }
        }
        let Ok(doc) = self.fetch_discovery_doc().await else {
            return OidcPublicEndpoints::default();
        };
        let endpoints = OidcPublicEndpoints {
            authorization_endpoint: clean_opt(doc.authorization_endpoint),
            token_endpoint: clean_opt(doc.token_endpoint),
            end_session_endpoint: clean_opt(doc.end_session_endpoint),
            userinfo_endpoint: clean_opt(doc.userinfo_endpoint),
        };
        let mut guard = self.cache.write().await;
        if guard.resolved_jwks_url.is_none() {
            let trimmed = doc.jwks_uri.trim();
            if !trimmed.is_empty() {
                guard.resolved_jwks_url = Some(trimmed.to_string());
            }
        }
        guard.public_endpoints = Some(endpoints.clone());
        endpoints
    }

    pub async fn verify_bearer_token(
        &self,
        token: &str,
    ) -> Result<VerifiedOidcIdentity, OidcError> {
        if !self.config.enabled {
            return Err(OidcError::Disabled);
        }

        let header = decode_header(token).map_err(|e| OidcError::InvalidHeader(e.to_string()))?;
        if !is_allowed_asymmetric_alg(header.alg) {
            return Err(OidcError::UnsupportedAlgorithm);
        }

        let jwk = self.resolve_jwk(header.kid.as_deref(), header.alg).await?;
        let decoding_key =
            DecodingKey::from_jwk(&jwk).map_err(|e| OidcError::InvalidJwks(e.to_string()))?;

        let mut validation = Validation::new(header.alg);
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.leeway = JWT_LEEWAY_SECS;

        if let Some(issuer) = self
            .config
            .issuer_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            validation.set_issuer(&[issuer]);
        }
        let expected_audience = self
            .config
            .audience
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                self.config
                    .client_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            });
        if let Some(audience) = expected_audience {
            validation.set_audience(&[audience]);
        } else {
            validation.validate_aud = false;
        }

        let token_data = decode::<Map<String, Value>>(token, &decoding_key, &validation)
            .map_err(|_| OidcError::InvalidToken)?;

        let jwt_role = extract_role_from_claims(&token_data.claims, &self.config);
        let subject = claim_non_empty_str(&token_data.claims, "sub");
        let mut actor = extract_preferred_actor(&token_data.claims, subject.as_deref())
            .or_else(|| subject.clone())
            .unwrap_or_else(|| "oidc-user".to_string());
        let mut groups = extract_groups_from_claims(&token_data.claims, &self.config);
        let session_id = claim_non_empty_str(&token_data.claims, "sid");
        let expires_at = token_data.claims.get("exp").and_then(Value::as_u64);

        let need_actor = !has_readable_actor_claim(&token_data.claims, subject.as_deref());
        let need_role = jwt_role.is_none();

        let userinfo = if need_actor || need_role {
            match subject.as_deref() {
                Some(sub) => self.resolve_userinfo(sub, token, need_role).await,
                None if need_role => self.fetch_userinfo_uncached(token).await,
                None => None,
            }
        } else {
            None
        };

        if need_actor {
            if let Some(resolved_actor) = userinfo.as_ref().and_then(|u| u.actor.clone()) {
                actor = resolved_actor;
            }
        }

        // Sécurité fail-closed :
        // - Si le JWT porte déjà un rôle reconnu, `userinfo` ne peut jamais l'élever ni le remplacer.
        // - Si le JWT est dépourvu de rôle (ex. Machine User `client_credentials` Zitadel),
        //   on résout en secours via `userinfo_endpoint` (cache borné TTL 30 s) et on refuse
        //   via `OidcError::MissingRole` (HTTP 403 côté serveur) si aucun rôle reconnu n'est trouvé.
        let role = match jwt_role {
            Some(r) => r,
            None => {
                if let Some(ui) = userinfo.as_ref() {
                    for g in &ui.groups {
                        if !g.is_empty() && !groups.iter().any(|cur| cur.eq_ignore_ascii_case(g)) {
                            groups.push(g.clone());
                        }
                    }
                }
                userinfo
                    .as_ref()
                    .and_then(|u| u.role)
                    .ok_or(OidcError::MissingRole)?
            }
        };

        Ok(VerifiedOidcIdentity {
            actor,
            role,
            session_id,
            subject,
            expires_at,
            groups,
        })
    }

    async fn resolve_userinfo(
        &self,
        subject: &str,
        token: &str,
        need_role: bool,
    ) -> Option<CachedUserInfo> {
        {
            let guard = self.cache.read().await;
            if let Some(entry) = guard.userinfo_cache.get(subject) {
                let ttl = if need_role {
                    USERINFO_ROLE_CACHE_TTL
                } else if entry.actor.is_some() {
                    USERINFO_CACHE_TTL
                } else {
                    USERINFO_NEGATIVE_TTL
                };
                if entry.fetched_at.elapsed() < ttl {
                    return Some(entry.clone());
                }
            }
        }

        let userinfo_url = self.resolve_userinfo_endpoint().await?;
        let fetched = self
            .fetch_userinfo_profile(&userinfo_url, Some(subject), token)
            .await;

        let entry = match fetched {
            Some(ui) => ui,
            None => CachedUserInfo {
                actor: None,
                role: None,
                groups: Vec::new(),
                fetched_at: Instant::now(),
            },
        };

        let mut guard = self.cache.write().await;
        if guard.userinfo_cache.len() >= MAX_USERINFO_CACHE_ENTRIES
            && !guard.userinfo_cache.contains_key(subject)
        {
            guard.userinfo_cache.retain(|_, v| {
                let ttl = if v.actor.is_some() || v.role.is_some() {
                    USERINFO_CACHE_TTL
                } else {
                    USERINFO_NEGATIVE_TTL
                };
                v.fetched_at.elapsed() < ttl
            });
            if guard.userinfo_cache.len() >= MAX_USERINFO_CACHE_ENTRIES {
                if let Some(oldest_key) = guard
                    .userinfo_cache
                    .iter()
                    .min_by_key(|(_, v)| v.fetched_at)
                    .map(|(k, _)| k.clone())
                {
                    guard.userinfo_cache.remove(&oldest_key);
                }
            }
        }
        guard
            .userinfo_cache
            .insert(subject.to_string(), entry.clone());
        Some(entry)
    }

    async fn fetch_userinfo_uncached(&self, token: &str) -> Option<CachedUserInfo> {
        let userinfo_url = self.resolve_userinfo_endpoint().await?;
        self.fetch_userinfo_profile(&userinfo_url, None, token)
            .await
    }

    async fn resolve_userinfo_endpoint(&self) -> Option<String> {
        let cached = {
            let guard = self.cache.read().await;
            guard
                .public_endpoints
                .as_ref()
                .and_then(|ep| ep.userinfo_endpoint.clone())
        };
        match cached {
            Some(url) => Some(url),
            None => self.discover_public_endpoints().await.userinfo_endpoint,
        }
    }

    async fn fetch_userinfo_profile(
        &self,
        userinfo_url: &str,
        expected_subject: Option<&str>,
        token: &str,
    ) -> Option<CachedUserInfo> {
        let resp = self
            .http
            .get(userinfo_url)
            .bearer_auth(token)
            .timeout(USERINFO_HTTP_TIMEOUT)
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let profile = resp.json::<Map<String, Value>>().await.ok()?;
        if let (Some(expected), Some(resp_sub)) =
            (expected_subject, claim_non_empty_str(&profile, "sub"))
        {
            if resp_sub != expected {
                return None;
            }
        }
        Some(CachedUserInfo {
            actor: extract_preferred_actor(&profile, expected_subject),
            role: extract_role_from_claims(&profile, &self.config),
            groups: extract_groups_from_claims(&profile, &self.config),
            fetched_at: Instant::now(),
        })
    }

    async fn resolve_jwk(&self, kid: Option<&str>, alg: Algorithm) -> Result<Jwk, OidcError> {
        {
            let guard = self.cache.read().await;
            if let (Some(jwks), Some(fetched_at)) = (&guard.jwks, guard.fetched_at) {
                if fetched_at.elapsed() < self.ttl {
                    if let Some(jwk) = find_matching_jwk(jwks, kid, alg) {
                        return Ok(jwk);
                    }
                }
            }
        }
        let refreshed = self.refresh_jwks_if_allowed().await?;
        find_matching_jwk(&refreshed, kid, alg).ok_or(OidcError::KeyNotFound)
    }

    async fn refresh_jwks_if_allowed(&self) -> Result<JwkSet, OidcError> {
        let _refresh_guard = self.refresh_lock.lock().await;

        let cached_url = {
            let mut guard = self.cache.write().await;
            let cache_fresh = guard.fetched_at.is_some_and(|ts| ts.elapsed() < self.ttl);
            let in_cooldown = guard
                .last_refresh_attempt
                .is_some_and(|ts| ts.elapsed() < self.refresh_cooldown);

            if cache_fresh && in_cooldown {
                if let Some(jwks) = &guard.jwks {
                    return Ok(jwks.clone());
                }
            }

            guard.last_refresh_attempt = Some(Instant::now());
            guard.resolved_jwks_url.clone()
        };

        let (jwks_url, discovered_endpoints) = match cached_url {
            Some(url) => (url, None),
            None => self.discover_jwks_url().await?,
        };

        let resp = self
            .http
            .get(&jwks_url)
            .send()
            .await
            .map_err(|e| OidcError::Http(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(OidcError::Http(format!(
                "statut HTTP {} lors de la récupération JWKS",
                resp.status().as_u16()
            )));
        }

        let jwks: JwkSet = resp
            .json()
            .await
            .map_err(|e| OidcError::InvalidJwks(e.to_string()))?;

        let mut guard = self.cache.write().await;
        if guard.resolved_jwks_url.is_none() {
            guard.resolved_jwks_url = Some(jwks_url);
        }
        if guard.public_endpoints.is_none() && discovered_endpoints.is_some() {
            guard.public_endpoints = discovered_endpoints;
        }
        guard.jwks = Some(jwks.clone());
        guard.fetched_at = Some(Instant::now());
        Ok(jwks)
    }

    async fn discover_jwks_url(&self) -> Result<(String, Option<OidcPublicEndpoints>), OidcError> {
        if let Some(explicit) = self
            .config
            .jwks_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Ok((explicit.to_string(), None));
        }

        let doc = self.fetch_discovery_doc().await?;
        let trimmed = doc.jwks_uri.trim();
        if trimmed.is_empty() {
            return Err(OidcError::InvalidJwks(
                "champ jwks_uri vide dans openid-configuration".to_string(),
            ));
        }
        let endpoints = OidcPublicEndpoints {
            authorization_endpoint: clean_opt(doc.authorization_endpoint),
            token_endpoint: clean_opt(doc.token_endpoint),
            end_session_endpoint: clean_opt(doc.end_session_endpoint),
            userinfo_endpoint: clean_opt(doc.userinfo_endpoint),
        };
        Ok((trimmed.to_string(), Some(endpoints)))
    }

    async fn fetch_discovery_doc(&self) -> Result<OidcDiscoveryDoc, OidcError> {
        let issuer = self
            .config
            .issuer_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                OidcError::InvalidConfig(
                    "TRIMTAB_OIDC_ISSUER ou TRIMTAB_OIDC_JWKS_URL requis".to_string(),
                )
            })?;

        let discovery_url = format!(
            "{}/.well-known/openid-configuration",
            issuer.trim_end_matches('/')
        );
        let resp = self
            .http
            .get(&discovery_url)
            .send()
            .await
            .map_err(|e| OidcError::Http(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(OidcError::Http(format!(
                "statut HTTP {} sur openid-configuration",
                resp.status().as_u16()
            )));
        }
        let doc = resp
            .json::<OidcDiscoveryDoc>()
            .await
            .map_err(|e| OidcError::InvalidJwks(e.to_string()))?;
        if let Some(doc_issuer) = doc
            .issuer
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if doc_issuer.trim_end_matches('/') != issuer.trim_end_matches('/') {
                return Err(OidcError::InvalidJwks(format!(
                    "issuer découvert '{doc_issuer}' divergent de '{issuer}'"
                )));
            }
        }
        let allow_http = issuer.to_ascii_lowercase().starts_with("http://");
        validate_oidc_endpoint_url(&doc.jwks_uri, allow_http, "jwks_uri")?;
        if let Some(ui) = doc
            .userinfo_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            validate_oidc_endpoint_url(ui, allow_http, "userinfo_endpoint")?;
        }
        Ok(doc)
    }
}

fn validate_oidc_endpoint_url(raw: &str, allow_http: bool, field: &str) -> Result<(), OidcError> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    let valid_scheme =
        lower.starts_with("https://") || (allow_http && lower.starts_with("http://"));
    if !valid_scheme || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(OidcError::InvalidJwks(format!(
            "URL '{field}' non autorisée dans openid-configuration"
        )));
    }
    Ok(())
}

fn clean_opt(value: Option<String>) -> Option<String> {
    value
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[derive(Debug, Deserialize)]
struct OidcDiscoveryDoc {
    #[serde(default)]
    issuer: Option<String>,
    jwks_uri: String,
    #[serde(default)]
    authorization_endpoint: Option<String>,
    #[serde(default)]
    token_endpoint: Option<String>,
    #[serde(default)]
    end_session_endpoint: Option<String>,
    #[serde(default)]
    userinfo_endpoint: Option<String>,
}

fn is_allowed_asymmetric_alg(alg: Algorithm) -> bool {
    matches!(
        alg,
        Algorithm::RS256
            | Algorithm::RS384
            | Algorithm::RS512
            | Algorithm::PS256
            | Algorithm::PS384
            | Algorithm::PS512
            | Algorithm::ES256
            | Algorithm::ES384
            | Algorithm::EdDSA
    )
}

fn jwk_matches_signing_alg(jwk: &Jwk, alg: Algorithm) -> bool {
    if let Some(use_) = &jwk.common.public_key_use {
        if *use_ != PublicKeyUse::Signature {
            return false;
        }
    }
    if let Some(key_alg) = jwk.common.key_algorithm {
        let expected = match alg {
            Algorithm::RS256 => KeyAlgorithm::RS256,
            Algorithm::RS384 => KeyAlgorithm::RS384,
            Algorithm::RS512 => KeyAlgorithm::RS512,
            Algorithm::PS256 => KeyAlgorithm::PS256,
            Algorithm::PS384 => KeyAlgorithm::PS384,
            Algorithm::PS512 => KeyAlgorithm::PS512,
            Algorithm::ES256 => KeyAlgorithm::ES256,
            Algorithm::ES384 => KeyAlgorithm::ES384,
            Algorithm::EdDSA => KeyAlgorithm::EdDSA,
            _ => return false,
        };
        if key_alg != expected {
            return false;
        }
    }
    true
}

fn find_matching_jwk(jwks: &JwkSet, kid: Option<&str>, alg: Algorithm) -> Option<Jwk> {
    if let Some(expected_kid) = kid {
        return jwks
            .keys
            .iter()
            .find(|k| {
                k.common.key_id.as_deref() == Some(expected_kid) && jwk_matches_signing_alg(k, alg)
            })
            .cloned();
    }
    let eligible: Vec<&Jwk> = jwks
        .keys
        .iter()
        .filter(|k| jwk_matches_signing_alg(k, alg))
        .collect();
    if eligible.len() == 1 {
        return eligible.first().copied().cloned();
    }
    None
}

fn has_readable_actor_claim(claims: &Map<String, Value>, subject: Option<&str>) -> bool {
    extract_preferred_actor(claims, subject).is_some_and(|actor| {
        !is_opaque_identifier(&actor)
            && subject.is_none_or(|s| s != actor || !is_opaque_identifier(s))
    })
}

fn is_opaque_identifier(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.len() >= 8 && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if let Some((local, _domain)) = trimmed.split_once('@') {
        if local.len() >= 8 && local.bytes().all(|b| b.is_ascii_digit()) {
            return true;
        }
    }
    if is_uuid_like(trimmed) {
        return true;
    }
    if let Some((prefix, rest)) = trimmed.split_once('|') {
        if !prefix.is_empty() && rest.len() >= 6 {
            return true;
        }
    }
    false
}

fn is_uuid_like(value: &str) -> bool {
    if value.len() != 36 {
        return false;
    }
    let mut parts = value.split('-');
    for expected in [8usize, 4, 4, 4, 12] {
        let Some(seg) = parts.next() else {
            return false;
        };
        if seg.len() != expected || !seg.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
    }
    parts.next().is_none()
}

fn extract_preferred_actor(claims: &Map<String, Value>, subject: Option<&str>) -> Option<String> {
    let candidates: Vec<String> = [
        claim_non_empty_str(claims, "name"),
        claim_non_empty_str(claims, "preferred_username"),
        claim_non_empty_str(claims, "email"),
        claim_non_empty_str(claims, "nickname"),
        claim_non_empty_str(claims, "given_name"),
    ]
    .into_iter()
    .flatten()
    .collect();

    if let Some(readable) = candidates.iter().find(|c| {
        !is_opaque_identifier(c)
            && subject.is_none_or(|s| s != c.as_str() || !is_opaque_identifier(s))
    }) {
        return Some(readable.clone());
    }
    candidates.into_iter().next()
}

fn claim_non_empty_str(claims: &Map<String, Value>, key: &str) -> Option<String> {
    claims
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn collect_role_claim_values<'a>(
    claims: &'a Map<String, Value>,
    config: &OidcConfig,
) -> Vec<&'a Value> {
    let mut values: Vec<&'a Value> = Vec::new();
    let role_claim = config.role_claim.trim();
    if !role_claim.is_empty() {
        if let Some(val) = lookup_claim_value(claims, role_claim) {
            values.push(val);
        }
    }

    let expected_aud = config
        .audience
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            config
                .client_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });
    if let Some(aud) = expected_aud {
        let qualified = format!("urn:zitadel:iam:org:project:{aud}:roles");
        if qualified != role_claim {
            if let Some(val) = claims.get(&qualified) {
                values.push(val);
            }
        }
    }

    const ZITADEL_PROJECTS_ROLES: &str = "urn:zitadel:iam:org:projects:roles";
    if role_claim != ZITADEL_PROJECTS_ROLES {
        if let Some(val) = claims.get(ZITADEL_PROJECTS_ROLES) {
            values.push(val);
        }
    }

    values
}

/// Extrait le rôle (`human`, `agent` ou `viewer`) en mode *fail-closed* strict.
/// Retourne `None` lorsqu'aucun rôle reconnu n'est présent (jamais de repli implicite sur `agent`).
/// Précédence explicite : `human > agent > viewer`.
pub fn extract_role_from_claims(
    claims: &Map<String, Value>,
    config: &OidcConfig,
) -> Option<ActorRole> {
    let values = collect_role_claim_values(claims, config);
    if values.is_empty() {
        return None;
    }

    let human_val = config.human_role_value.trim();
    let agent_val = config.agent_role_value.trim();
    let viewer_val = config.viewer_role_value.trim();

    let has_human =
        !human_val.is_empty() && values.iter().any(|val| value_contains_role(val, human_val));
    let has_agent =
        !agent_val.is_empty() && values.iter().any(|val| value_contains_role(val, agent_val));
    let has_viewer = !viewer_val.is_empty()
        && values
            .iter()
            .any(|val| value_contains_role(val, viewer_val));

    if has_human {
        Some(ActorRole::Human)
    } else if has_agent {
        Some(ActorRole::Agent)
    } else if has_viewer {
        Some(ActorRole::Viewer)
    } else {
        None
    }
}

/// Collecte les groupes et rôles déclarés par le fournisseur OIDC (dédoublonnés),
/// incluant les claims Zitadel qualifiés par audience et multi-projets.
pub fn extract_groups_from_claims(claims: &Map<String, Value>, config: &OidcConfig) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut values: Vec<&Value> = Vec::new();
    let groups_path = config.groups_claim.trim();
    if !groups_path.is_empty() {
        if let Some(value) = lookup_claim_value(claims, groups_path) {
            values.push(value);
        }
    }
    values.extend(collect_role_claim_values(claims, config));

    for value in values {
        let names: Vec<String> = match value {
            Value::String(s) => vec![s.trim().to_string()],
            Value::Array(items) => items
                .iter()
                .filter_map(Value::as_str)
                .map(|s| s.trim().to_string())
                .collect(),
            Value::Object(map) => map.keys().map(|k| k.trim().to_string()).collect(),
            _ => Vec::new(),
        };
        for name in names {
            if !name.is_empty() && !out.iter().any(|g| g.eq_ignore_ascii_case(&name)) {
                out.push(name);
            }
        }
    }
    out
}

fn lookup_claim_value<'a>(claims: &'a Map<String, Value>, path: &str) -> Option<&'a Value> {
    if let Some(direct) = claims.get(path) {
        return Some(direct);
    }
    let mut parts = path.split('.');
    let first = parts.next()?;
    let mut current = claims.get(first)?;
    for segment in parts {
        current = current.as_object()?.get(segment)?;
    }
    Some(current)
}

fn value_contains_role(value: &Value, expected: &str) -> bool {
    match value {
        Value::String(s) => s.trim().eq_ignore_ascii_case(expected),
        Value::Array(items) => items
            .iter()
            .filter_map(Value::as_str)
            .any(|s| s.trim().eq_ignore_ascii_case(expected)),
        Value::Object(map) => map.keys().any(|k| k.trim().eq_ignore_ascii_case(expected)),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use axum::routing::get;
    use axum::{Json, Router};
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use serde_json::json;
    use tokio::net::TcpListener;

    use crate::{ActorRole, OidcConfig, OidcVerifier};

    use super::extract_role_from_claims;

    #[test]
    fn extracts_roles_fail_closed_with_precedence_and_zitadel_qualified_claims() {
        let cfg = OidcConfig {
            audience: Some("proj-99".to_string()),
            role_claim: "urn:zitadel:iam:org:project:roles".to_string(),
            ..OidcConfig::default()
        };
        let viewer = json!({ "urn:zitadel:iam:org:project:roles": { "viewer": {} } });
        let viewer_qualified =
            json!({ "urn:zitadel:iam:org:project:proj-99:roles": { "viewer": {} } });
        let viewer_projects = json!({ "urn:zitadel:iam:org:projects:roles": { "viewer": {} } });
        let viewer_plus_human =
            json!({ "urn:zitadel:iam:org:project:roles": { "human": {}, "viewer": {} } });
        let viewer_plus_agent =
            json!({ "urn:zitadel:iam:org:project:roles": { "agent": {}, "viewer": {} } });
        let human = json!({ "urn:zitadel:iam:org:project:roles": { "human": {} } });
        let both = json!({ "urn:zitadel:iam:org:project:roles": { "human": {}, "agent": {} } });
        let empty = json!({});
        let unknown = json!({ "urn:zitadel:iam:org:project:roles": { "guest": {} } });

        assert_eq!(
            extract_role_from_claims(viewer.as_object().expect("obj"), &cfg),
            Some(ActorRole::Viewer)
        );
        assert_eq!(
            extract_role_from_claims(viewer_qualified.as_object().expect("obj"), &cfg),
            Some(ActorRole::Viewer)
        );
        assert_eq!(
            extract_role_from_claims(viewer_projects.as_object().expect("obj"), &cfg),
            Some(ActorRole::Viewer)
        );
        assert_eq!(
            extract_role_from_claims(viewer_plus_human.as_object().expect("obj"), &cfg),
            Some(ActorRole::Human)
        );
        assert_eq!(
            extract_role_from_claims(viewer_plus_agent.as_object().expect("obj"), &cfg),
            Some(ActorRole::Agent)
        );
        assert_eq!(
            extract_role_from_claims(human.as_object().expect("obj"), &cfg),
            Some(ActorRole::Human)
        );
        assert_eq!(
            extract_role_from_claims(both.as_object().expect("obj"), &cfg),
            Some(ActorRole::Human)
        );
        assert_eq!(
            extract_role_from_claims(empty.as_object().expect("obj"), &cfg),
            None
        );
        assert_eq!(
            extract_role_from_claims(unknown.as_object().expect("obj"), &cfg),
            None
        );
    }

    #[tokio::test]
    async fn verifies_ed25519_jwks_fail_closed_userinfo_fallback_and_anti_elevation() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        use axum::http::HeaderMap;

        use crate::OidcError;

        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("pkcs8");
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("pair");
        let pub_x = URL_SAFE_NO_PAD.encode(pair.public_key().as_ref());
        let jwk = json!({
            "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA",
            "use": "sig", "kid": "k1", "x": pub_x
        });

        let userinfo_hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&userinfo_hits);

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let issuer = format!("http://{addr}");
        let iss_clone = issuer.clone();
        let app = Router::new()
            .route(
                "/.well-known/openid-configuration",
                get(move || {
                    let iss = iss_clone.clone();
                    async move {
                        Json(json!({
                            "issuer": iss,
                            "jwks_uri": format!("{iss}/keys"),
                            "authorization_endpoint": format!("{iss}/oauth/v2/authorize"),
                            "token_endpoint": format!("{iss}/oauth/v2/token"),
                            "userinfo_endpoint": format!("{iss}/oidc/v1/userinfo")
                        }))
                    }
                }),
            )
            .route(
                "/keys",
                get(move || async move { Json(json!({ "keys": [jwk] })) }),
            )
            .route(
                "/oidc/v1/userinfo",
                get(move |headers: HeaderMap| {
                    let hits = Arc::clone(&hits_clone);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        let payload_b64 = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .and_then(|s| s.strip_prefix("Bearer "))
                            .and_then(|t| t.split('.').nth(1))
                            .unwrap_or("");
                        let bytes = URL_SAFE_NO_PAD.decode(payload_b64).unwrap_or_default();
                        let val: serde_json::Value =
                            serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
                        let sub = val["sub"].as_str().unwrap_or("");
                        match sub {
                            "svc-viewer" => Json(json!({
                                "sub": "svc-viewer",
                                "preferred_username": "svc-readonly",
                                "urn:zitadel:iam:org:project:trimtab-lib-test:roles": {
                                    "viewer": { "org": "demo" }
                                }
                            })),
                            "svc-agent" => Json(json!({
                                "sub": "svc-agent",
                                "preferred_username": "bot-agent",
                                "urn:zitadel:iam:org:project:roles": {
                                    "human": { "org": "demo" }
                                }
                            })),
                            _ => Json(json!({
                                "sub": sub,
                                "preferred_username": "sans-role"
                            })),
                        }
                    }
                }),
            );
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cfg = OidcConfig {
            enabled: true,
            issuer_url: Some(issuer.clone()),
            audience: Some("trimtab-lib-test".to_string()),
            role_claim: "urn:zitadel:iam:org:project:roles".to_string(),
            ..OidcConfig::default()
        };
        let verifier = OidcVerifier::new(cfg).expect("verifier");
        let now = trimtab_core::now_unix_secs();
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some("k1".to_string());
        let enc = EncodingKey::from_ed_der(pkcs8.as_ref());

        // 1. Découverte PKCE publique
        let eps = verifier.discover_public_endpoints().await;
        assert_eq!(
            eps.authorization_endpoint.as_deref(),
            Some(format!("{issuer}/oauth/v2/authorize").as_str())
        );

        // 2. Fail-closed strict : JWT valide sans rôle ni dans JWT ni dans userinfo -> MissingRole
        let jwt_no_role = encode(
            &header,
            &json!({
                "iss": issuer, "aud": "trimtab-lib-test", "sub": "u-norole",
                "name": "Sans Role", "exp": now + 600, "iat": now
            }),
            &enc,
        )
        .expect("sign");
        let err = verifier
            .verify_bearer_token(&jwt_no_role)
            .await
            .expect_err("must fail closed");
        assert!(matches!(err, OidcError::MissingRole), "err={err:?}");

        // 3. Machine User client_credentials sans rôle dans JWT -> secours userinfo + cache TTL 30s
        let hits_before = userinfo_hits.load(Ordering::SeqCst);
        let jwt_machine = encode(
            &header,
            &json!({
                "iss": issuer, "aud": "trimtab-lib-test", "sub": "svc-viewer",
                "exp": now + 600, "iat": now
            }),
            &enc,
        )
        .expect("sign");
        let id1 = verifier
            .verify_bearer_token(&jwt_machine)
            .await
            .expect("v1");
        assert_eq!(id1.role, ActorRole::Viewer);
        assert_eq!(id1.actor, "svc-readonly");
        assert_eq!(userinfo_hits.load(Ordering::SeqCst), hits_before + 1);

        let id2 = verifier
            .verify_bearer_token(&jwt_machine)
            .await
            .expect("v2");
        assert_eq!(id2.role, ActorRole::Viewer);
        assert_eq!(userinfo_hits.load(Ordering::SeqCst), hits_before + 1);

        // 4. Anti-élévation : JWT avec rôle explicite `agent` ne peut jamais être élevé en `human` via userinfo
        let jwt_agent = encode(
            &header,
            &json!({
                "iss": issuer, "aud": "trimtab-lib-test", "sub": "svc-agent",
                "exp": now + 600, "iat": now,
                "urn:zitadel:iam:org:project:roles": { "agent": {} }
            }),
            &enc,
        )
        .expect("sign");
        let id_agent = verifier
            .verify_bearer_token(&jwt_agent)
            .await
            .expect("agent");
        assert_eq!(id_agent.role, ActorRole::Agent);
        assert_eq!(id_agent.actor, "bot-agent");
    }
}
