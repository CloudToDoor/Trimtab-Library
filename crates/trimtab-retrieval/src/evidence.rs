//! Modèle canonique de citation/preuve vérifiable et de chronologie (`KnowledgeTimeline`)
//! partagé entre `Trimtab-Community` et `Trimtab-Enterprise` (signable PQC hybride, D029).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Nature de la source d'une preuve citée.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CitationSourceKind {
    VaultNote,
    CodeSymbol,
    TaskAudit,
    TaskEvidence,
    GitCommit,
    ExternalProbe,
}

impl CitationSourceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VaultNote => "vault_note",
            Self::CodeSymbol => "code_symbol",
            Self::TaskAudit => "task_audit",
            Self::TaskEvidence => "task_evidence",
            Self::GitCommit => "git_commit",
            Self::ExternalProbe => "external_probe",
        }
    }
}

/// Décomposition transparente du score de récupération (auditabilité Niveau 7).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ScoreBreakdown {
    pub rrf_score: f32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lexical_rank: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lexical_score: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vector_rank: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vector_score: Option<f32>,
    pub authority_weight: f32,
}

/// Citation vérifiable pointant vers un passage exact (fichier, lignes, révision, statut).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvidenceCitation {
    pub source_kind: CitationSourceKind,
    /// Identifiant de dépôt (`repo_id`), de vault (`vault_id`) ou de projet.
    pub container_id: String,
    /// Chemin relatif du fichier/note ou identifiant d'entité (`trimtab-T-0043`).
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section_or_symbol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    pub excerpt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<ScoreBreakdown>,
}

impl EvidenceCitation {
    /// Empreinte SHA-256 canonique (hexadécimal minuscule) des champs factuels de la citation,
    /// utilisable comme entrée déterministe pour le sceau PQC `Ed25519 + ML-DSA-65` côté Enterprise.
    pub fn canonical_sha256(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"trimtab.evidence_citation.v1\0");
        hasher.update(self.source_kind.as_str().as_bytes());
        hasher.update(b"\0");
        hasher.update(self.container_id.as_bytes());
        hasher.update(b"\0");
        hasher.update(self.path.as_bytes());
        hasher.update(b"\0");
        hasher.update(self.section_or_symbol.as_deref().unwrap_or("").as_bytes());
        hasher.update(b"\0");
        hasher.update(self.start_line.map_or(0u64, |v| v as u64).to_le_bytes());
        hasher.update(self.end_line.map_or(0u64, |v| v as u64).to_le_bytes());
        hasher.update(self.commit_sha.as_deref().unwrap_or("").as_bytes());
        hasher.update(b"\0");
        hasher.update(self.doc_status.as_deref().unwrap_or("").as_bytes());
        hasher.update(b"\0");
        hasher.update(self.updated_at.as_deref().unwrap_or("").as_bytes());
        hasher.update(b"\0");
        hasher.update(self.excerpt.as_bytes());
        hex::encode(hasher.finalize())
    }
}

/// Étape chronologique d'une reconstitution historique avec sa ou ses preuves exactes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimelineStep {
    pub timestamp: String,
    pub category: String,
    pub title: String,
    pub summary: String,
    pub authoritative: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by: Option<String>,
    pub citations: Vec<EvidenceCitation>,
}

/// Reconstitution historique exhaustive et traçable d'un sujet (réponse au test Niveau 7).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KnowledgeTimeline {
    pub project_id: String,
    pub query: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_authority_summary: Option<String>,
    pub steps: Vec<TimelineStep>,
    pub bundle_sha256: String,
}

impl KnowledgeTimeline {
    /// Calcule l'empreinte SHA-256 déterministe de l'ensemble de la chronologie et de ses citations.
    pub fn compute_bundle_sha256(project_id: &str, query: &str, steps: &[TimelineStep]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"trimtab.knowledge_timeline.v1\0");
        hasher.update(project_id.as_bytes());
        hasher.update(b"\0");
        hasher.update(query.as_bytes());
        hasher.update(b"\0");
        for step in steps {
            hasher.update(step.timestamp.as_bytes());
            hasher.update(b"\0");
            hasher.update(step.category.as_bytes());
            hasher.update(b"\0");
            hasher.update(step.title.as_bytes());
            hasher.update(b"\0");
            hasher.update(if step.authoritative { b"1" } else { b"0" });
            hasher.update(b"\0");
            for cit in &step.citations {
                hasher.update(cit.canonical_sha256().as_bytes());
                hasher.update(b"\0");
            }
        }
        hex::encode(hasher.finalize())
    }
}

#[cfg(test)]
mod tests {
    use super::{CitationSourceKind, EvidenceCitation, KnowledgeTimeline, TimelineStep};

    #[test]
    fn canonical_digest_is_deterministic_and_sensitive_to_lines() {
        let mut cit = EvidenceCitation {
            source_kind: CitationSourceKind::VaultNote,
            container_id: "principal".to_string(),
            path: "04-Decisions/Registre.md".to_string(),
            section_or_symbol: Some("D029".to_string()),
            start_line: Some(15),
            end_line: Some(32),
            commit_sha: Some("10c6bcb".to_string()),
            doc_status: Some("active".to_string()),
            updated_at: Some("2027-01-02".to_string()),
            excerpt: "Socle partagé trimtab-retrieval".to_string(),
            score: None,
        };
        let d1 = cit.canonical_sha256();
        let d2 = cit.canonical_sha256();
        assert_eq!(d1, d2);
        assert_eq!(d1.len(), 64);

        cit.end_line = Some(33);
        assert_ne!(d1, cit.canonical_sha256());

        let step = TimelineStep {
            timestamp: "2027-01-02T11:14:00+01:00".to_string(),
            category: "decision".to_string(),
            title: "D029".to_string(),
            summary: "Validation architecture Retrieval v2".to_string(),
            authoritative: true,
            superseded_by: None,
            citations: vec![cit],
        };
        let bundle = KnowledgeTimeline::compute_bundle_sha256("trimtab", "D029", &[step]);
        assert_eq!(bundle.len(), 64);
    }
}
