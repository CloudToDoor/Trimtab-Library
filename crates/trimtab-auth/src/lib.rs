//! # `trimtab-auth`
//!
//! Authentification OIDC/JWKS Zero Trust (100 % Rust pur, `rust_crypto`, `#![forbid(unsafe_code)]`)
//! et séparation cryptographique stricte des rôles **`human` / `agent` / `viewer`** (D010, D027).

#![forbid(unsafe_code)]

pub mod oidc;

use serde::{Deserialize, Serialize};

pub use oidc::{
    extract_groups_from_claims, extract_role_from_claims, OidcError, OidcPublicEndpoints,
    OidcVerifier, VerifiedOidcIdentity,
};

/// Rôles strictement séparés pour le contrôle d'accès OIDC / API / MCP (D010, D027).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorRole {
    Human,
    Agent,
    Viewer,
    System,
}

impl ActorRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Agent => "agent",
            Self::Viewer => "viewer",
            Self::System => "system",
        }
    }

    pub fn from_str_slug(value: &str) -> Option<Self> {
        match value.trim() {
            "human" => Some(Self::Human),
            "agent" => Some(Self::Agent),
            "viewer" => Some(Self::Viewer),
            "system" => Some(Self::System),
            _ => None,
        }
    }

    /// Retourne `true` si le rôle est strictement en lecture seule (`viewer`, D027).
    pub const fn is_read_only(self) -> bool {
        matches!(self, Self::Viewer)
    }

    /// Retourne `true` si le rôle peut exécuter des mutations métier (`human`, `agent`, `system`).
    pub const fn can_write(self) -> bool {
        !matches!(self, Self::Viewer)
    }

    /// Un agent ne peut jamais résoudre une attente bloquante ; un viewer ne peut en résoudre aucune.
    pub const fn can_resolve_wait(self, blocking: bool) -> bool {
        match self {
            Self::Human => true,
            Self::Agent | Self::System => !blocking,
            Self::Viewer => false,
        }
    }

    /// Seul un humain peut modifier la configuration ou administrer l'instance.
    pub const fn can_modify_config(self) -> bool {
        matches!(self, Self::Human)
    }
}

/// Contexte d'identité résolu pour chaque requête HTTP ou appel MCP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActorContext {
    pub actor: String,
    pub role: ActorRole,
    pub session_id: Option<String>,
    pub oidc_subject: Option<String>,
    pub session_locked: bool,
    pub groups: Vec<String>,
}

impl ActorContext {
    pub fn from_verified_oidc(identity: VerifiedOidcIdentity) -> Self {
        let session_locked = identity.session_id.is_some();
        Self {
            actor: identity.actor,
            role: identity.role,
            session_id: identity.session_id,
            oidc_subject: identity.subject,
            session_locked,
            groups: identity.groups,
        }
    }

    pub fn viewer(actor: impl Into<String>) -> Self {
        Self {
            actor: actor.into(),
            role: ActorRole::Viewer,
            session_id: None,
            oidc_subject: None,
            session_locked: false,
            groups: Vec::new(),
        }
    }

    /// Retourne `true` si l'acteur est humain et membre du groupe administrateur configuré.
    pub fn is_instance_admin(&self, admin_group: &str) -> bool {
        self.role == ActorRole::Human
            && !admin_group.trim().is_empty()
            && self
                .groups
                .iter()
                .any(|g| g.eq_ignore_ascii_case(admin_group.trim()))
    }

    /// Scoppe un `session_id` fourni par l'appelant sous le sujet OIDC (`{sub}:{sid}`),
    /// tout en empêchant l'usurpation lorsque `session_locked` est vrai.
    pub fn scoped_session_id(&self, requested: Option<&str>) -> Option<String> {
        if self.session_locked {
            if let Some(ref locked) = self.session_id {
                return Some(match self.oidc_subject.as_deref() {
                    Some(sub) if !locked.starts_with(&format!("{sub}:")) => {
                        format!("{sub}:{locked}")
                    }
                    _ => locked.clone(),
                });
            }
        }
        let raw = requested
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(self.session_id.as_deref())?;
        Some(match self.oidc_subject.as_deref() {
            Some(sub) if !raw.starts_with(&format!("{sub}:")) => format!("{sub}:{raw}"),
            _ => raw.to_string(),
        })
    }
}

/// Configuration OIDC standard (JWT / JWKS + PKCE UI, compatible Zitadel, Keycloak et tout IdP).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OidcConfig {
    pub enabled: bool,
    pub issuer_url: Option<String>,
    pub jwks_url: Option<String>,
    pub client_id: Option<String>,
    pub audience: Option<String>,
    pub scopes: String,
    pub role_claim: String,
    pub human_role_value: String,
    pub agent_role_value: String,
    /// Valeur du rôle OIDC en lecture seule stricte (`TRIMTAB_OIDC_VIEWER_ROLE`, défaut `viewer`).
    pub viewer_role_value: String,
    pub groups_claim: String,
    pub admin_group: String,
}

impl OidcConfig {
    /// Retourne les scopes OIDC effectifs pour le flux PKCE navigateur.
    pub fn effective_scopes(&self) -> String {
        let base = self.scopes.trim();
        let mut scopes = if base.is_empty() {
            "openid profile email".to_string()
        } else {
            base.to_string()
        };
        if self
            .role_claim
            .trim()
            .starts_with("urn:zitadel:iam:org:project:roles")
            && !scopes
                .split_whitespace()
                .any(|s| s == "urn:zitadel:iam:org:project:roles")
        {
            scopes.push_str(" urn:zitadel:iam:org:project:roles");
        }
        scopes
    }
}

impl Default for OidcConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            issuer_url: None,
            jwks_url: None,
            client_id: None,
            audience: None,
            scopes: "openid profile email".to_string(),
            role_claim: "roles".to_string(),
            human_role_value: "human".to_string(),
            agent_role_value: "agent".to_string(),
            viewer_role_value: "viewer".to_string(),
            groups_claim: "groups".to_string(),
            admin_group: "administrateur".to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ActorContext, ActorRole, OidcConfig, VerifiedOidcIdentity};

    #[test]
    fn enforces_role_permissions_and_oidc_session_scoping() {
        assert!(ActorRole::Human.can_modify_config());
        assert!(ActorRole::Human.can_resolve_wait(true));
        assert!(!ActorRole::Agent.can_resolve_wait(true));
        assert!(ActorRole::Agent.can_write());
        assert!(ActorRole::Viewer.is_read_only());
        assert!(!ActorRole::Viewer.can_write());
        assert!(!ActorRole::Viewer.can_resolve_wait(false));

        let ctx = ActorContext::from_verified_oidc(VerifiedOidcIdentity {
            actor: "Agent Bot".to_string(),
            role: ActorRole::Agent,
            session_id: None,
            subject: Some("4029558909".to_string()),
            expires_at: None,
            groups: vec!["agent".to_string()],
        });
        assert_eq!(
            ctx.scoped_session_id(Some("sess-01")).as_deref(),
            Some("4029558909:sess-01")
        );
        assert_eq!(
            ctx.scoped_session_id(Some("4029558909:sess-01")).as_deref(),
            Some("4029558909:sess-01")
        );
        assert!(!ctx.is_instance_admin("administrateur"));

        let cfg = OidcConfig {
            role_claim: "urn:zitadel:iam:org:project:roles".to_string(),
            ..OidcConfig::default()
        };
        assert!(cfg
            .effective_scopes()
            .contains("urn:zitadel:iam:org:project:roles"));
    }
}
