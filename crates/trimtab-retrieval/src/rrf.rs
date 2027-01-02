//! Fusion déterministe *Reciprocal Rank Fusion* (RRF) entre classement lexical (BM25/FTS5)
//! et classement vectoriel (cosinus Qdrant), avec pondération d'autorité documentaire (D029).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub const DEFAULT_RRF_K: f32 = 60.0;

/// Candidat issu d'un canal de recherche (lexical ou vectoriel), ordonné par pertinence décroissante.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RankedItem {
    pub id: String,
    pub raw_score: f32,
    pub authority_weight: f32,
}

impl RankedItem {
    pub fn new(id: impl Into<String>, raw_score: f32) -> Self {
        Self {
            id: id.into(),
            raw_score,
            authority_weight: 1.0,
        }
    }

    pub fn with_authority(mut self, authority_weight: f32) -> Self {
        self.authority_weight = if authority_weight.is_finite() {
            authority_weight.clamp(0.10, 2.0)
        } else {
            1.0
        };
        self
    }
}

/// Configuration de la fusion RRF.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RrfConfig {
    /// Constante d'amortissement RRF (classiquement `60.0`).
    pub k: f32,
    /// Poids du canal lexical (FTS5/BM25).
    pub lexical_weight: f32,
    /// Poids du canal vectoriel (similarité cosinus).
    pub vector_weight: f32,
    /// Appliquer le multiplicateur `authority_weight` au score RRF final.
    pub apply_authority: bool,
}

impl Default for RrfConfig {
    fn default() -> Self {
        Self {
            k: DEFAULT_RRF_K,
            lexical_weight: 1.0,
            vector_weight: 1.0,
            apply_authority: true,
        }
    }
}

/// Résultat fusionné avec traçabilité complète des rangs et scores sources.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FusedHit {
    pub id: String,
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

#[derive(Default)]
struct FusionAcc {
    rrf_raw: f32,
    lexical_rank: Option<usize>,
    lexical_score: Option<f32>,
    vector_rank: Option<usize>,
    vector_score: Option<f32>,
    authority_weight: f32,
    has_authority: bool,
}

/// Fusionne deux classements ordonnés (`lexical` et `vector`) par *Reciprocal Rank Fusion* :
///
/// `score(d) = (w_lex / (k + rank_lex(d)) + w_vec / (k + rank_vec(d))) * authority_weight(d)`
///
/// Les rangs sont 1-indexés ; les doublons éventuels dans une même liste conservent leur meilleur
/// rang ; le tri final est 100 % déterministe (`rrf_score` décroissant puis `id` croissant).
pub fn reciprocal_rank_fusion(
    lexical: &[RankedItem],
    vector: &[RankedItem],
    config: &RrfConfig,
) -> Vec<FusedHit> {
    let k = if config.k.is_finite() && config.k > 0.0 {
        config.k
    } else {
        DEFAULT_RRF_K
    };
    let w_lex = if config.lexical_weight.is_finite() && config.lexical_weight >= 0.0 {
        config.lexical_weight
    } else {
        1.0
    };
    let w_vec = if config.vector_weight.is_finite() && config.vector_weight >= 0.0 {
        config.vector_weight
    } else {
        1.0
    };

    let mut acc: BTreeMap<String, FusionAcc> = BTreeMap::new();

    for (idx, item) in lexical.iter().enumerate() {
        let rank = idx + 1;
        let entry = acc.entry(item.id.clone()).or_default();
        if entry.lexical_rank.is_none() {
            entry.lexical_rank = Some(rank);
            entry.lexical_score = Some(sanitize_score(item.raw_score));
            entry.rrf_raw += w_lex / (k + (rank as f32));
        }
        update_authority(entry, item.authority_weight);
    }

    for (idx, item) in vector.iter().enumerate() {
        let rank = idx + 1;
        let entry = acc.entry(item.id.clone()).or_default();
        if entry.vector_rank.is_none() {
            entry.vector_rank = Some(rank);
            entry.vector_score = Some(sanitize_score(item.raw_score));
            entry.rrf_raw += w_vec / (k + (rank as f32));
        }
        update_authority(entry, item.authority_weight);
    }

    let mut hits: Vec<FusedHit> = acc
        .into_iter()
        .map(|(id, st)| {
            let auth = if st.has_authority {
                st.authority_weight
            } else {
                1.0
            };
            let mult = if config.apply_authority { auth } else { 1.0 };
            FusedHit {
                id,
                rrf_score: st.rrf_raw * mult,
                lexical_rank: st.lexical_rank,
                lexical_score: st.lexical_score,
                vector_rank: st.vector_rank,
                vector_score: st.vector_score,
                authority_weight: auth,
            }
        })
        .collect();

    hits.sort_by(|a, b| {
        b.rrf_score
            .total_cmp(&a.rrf_score)
            .then_with(|| a.id.cmp(&b.id))
    });
    hits
}

fn sanitize_score(score: f32) -> f32 {
    if score.is_finite() {
        score
    } else {
        0.0
    }
}

fn update_authority(entry: &mut FusionAcc, candidate: f32) {
    let clean = if candidate.is_finite() {
        candidate.clamp(0.10, 2.0)
    } else {
        1.0
    };
    if !entry.has_authority {
        entry.authority_weight = clean;
        entry.has_authority = true;
    } else {
        // En cas de divergence entre canaux, retient la valeur la plus prudente (minimale)
        // afin qu'un statut `superseded` ne soit jamais masqué.
        entry.authority_weight = entry.authority_weight.min(clean);
    }
}

#[cfg(test)]
mod tests {
    use super::{reciprocal_rank_fusion, RankedItem, RrfConfig};

    #[test]
    fn exact_lexical_and_vector_agreement_ranks_first() {
        // Scénario P-017 vs P-071 : le vecteur met P-071 en 1er, mais le lexical trouve P-017 en 1er.
        let lexical = vec![
            RankedItem::new("P-017", 12.4),
            RankedItem::new("moteur-guide", 4.1),
        ];
        let vector = vec![
            RankedItem::new("P-071", 0.89),
            RankedItem::new("P-017", 0.86),
        ];

        let fused = reciprocal_rank_fusion(&lexical, &vector, &RrfConfig::default());
        assert_eq!(fused[0].id, "P-017");
        assert_eq!(fused[0].lexical_rank, Some(1));
        assert_eq!(fused[0].vector_rank, Some(2));
    }

    #[test]
    fn authority_weight_prioritizes_active_decision_over_superseded() {
        let lexical = vec![
            RankedItem::new("old-doc", 10.0).with_authority(0.35),
            RankedItem::new("active-adr", 9.0).with_authority(1.35),
        ];
        let fused = reciprocal_rank_fusion(&lexical, &[], &RrfConfig::default());
        assert_eq!(fused[0].id, "active-adr");
    }
}
