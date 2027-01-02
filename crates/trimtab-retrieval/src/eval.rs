//! Métriques déterministes d'évaluation retrieval (`Recall@k`, `MRR`, `NDCG@k`, bruit)
//! pour la CI et les benchmarks terrain LM Studio (D029).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// Cas de test d'un jeu d'évaluation retrieval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalCase {
    pub query: String,
    /// Identifiants attendus (ex. `04-Decisions/Registre.md#D027` ou `src::security::oidc::OidcVerifier`).
    pub expected_ids: Vec<String>,
    /// Identifiants qui ne doivent PAS apparaître dans le top-k (ex. pièce `P-071` quand on cherche `P-017`,
    /// ou note `superseded` devant une décision active).
    #[serde(default)]
    pub forbidden_ids: Vec<String>,
}

/// Résultat d'évaluation d'une requête unique.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvalCaseResult {
    pub query: String,
    pub k: usize,
    pub recall_at_k: f32,
    pub reciprocal_rank: f32,
    pub ndcg_at_k: f32,
    pub forbidden_hits: usize,
}

/// Agrégat global d'une campagne d'évaluation retrieval.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct EvalMetrics {
    pub k: usize,
    pub cases_evaluated: usize,
    pub recall_at_k: f32,
    pub mrr: f32,
    pub ndcg_at_k: f32,
    pub forbidden_hit_rate: f32,
}

/// Évalue une liste d'identifiants classés `predicted_ids` face aux attendus et interdits sur le top-`k`.
pub fn evaluate_ranking(
    query: &str,
    predicted_ids: &[String],
    expected_ids: &[String],
    forbidden_ids: &[String],
    k: usize,
) -> EvalCaseResult {
    let cap = k.max(1);
    let top_k: Vec<&str> = predicted_ids.iter().take(cap).map(String::as_str).collect();
    let expected_set: BTreeSet<&str> = expected_ids.iter().map(String::as_str).collect();
    let forbidden_set: BTreeSet<&str> = forbidden_ids.iter().map(String::as_str).collect();

    if expected_set.is_empty() {
        let forbidden_hits = top_k
            .iter()
            .filter(|id| forbidden_set.contains(**id))
            .count();
        return EvalCaseResult {
            query: query.to_string(),
            k: cap,
            recall_at_k: 1.0,
            reciprocal_rank: 1.0,
            ndcg_at_k: 1.0,
            forbidden_hits,
        };
    }

    let mut matched = BTreeSet::new();
    let mut first_hit_rank: Option<usize> = None;
    let mut dcg: f64 = 0.0;
    let mut forbidden_hits: usize = 0;

    for (idx, &pred) in top_k.iter().enumerate() {
        let rank = idx + 1;
        if forbidden_set.contains(pred) {
            forbidden_hits += 1;
        }
        if expected_set.contains(pred) && matched.insert(pred) {
            if first_hit_rank.is_none() {
                first_hit_rank = Some(rank);
            }
            dcg += 1.0 / ((rank as f64) + 1.0).log2();
        }
    }

    let ideal_hits = expected_set.len().min(cap);
    let mut idcg: f64 = 0.0;
    for idx in 0..ideal_hits {
        let rank = idx + 1;
        idcg += 1.0 / ((rank as f64) + 1.0).log2();
    }

    let recall_at_k = (matched.len() as f32) / (expected_set.len() as f32);
    let reciprocal_rank = first_hit_rank.map_or(0.0, |r| 1.0 / (r as f32));
    let ndcg_at_k = if idcg > 0.0 { (dcg / idcg) as f32 } else { 0.0 };

    EvalCaseResult {
        query: query.to_string(),
        k: cap,
        recall_at_k,
        reciprocal_rank,
        ndcg_at_k,
        forbidden_hits,
    }
}

/// Agrège une série de résultats unitaires en métriques globales moyennées.
pub fn aggregate_eval_metrics(results: &[EvalCaseResult]) -> EvalMetrics {
    if results.is_empty() {
        return EvalMetrics::default();
    }
    let n = results.len() as f32;
    let k = results.first().map_or(0, |r| r.k);
    let sum_recall: f32 = results.iter().map(|r| r.recall_at_k).sum();
    let sum_mrr: f32 = results.iter().map(|r| r.reciprocal_rank).sum();
    let sum_ndcg: f32 = results.iter().map(|r| r.ndcg_at_k).sum();
    let bad_cases = results.iter().filter(|r| r.forbidden_hits > 0).count() as f32;

    EvalMetrics {
        k,
        cases_evaluated: results.len(),
        recall_at_k: sum_recall / n,
        mrr: sum_mrr / n,
        ndcg_at_k: sum_ndcg / n,
        forbidden_hit_rate: bad_cases / n,
    }
}

#[cfg(test)]
mod tests {
    use super::{aggregate_eval_metrics, evaluate_ranking};

    #[test]
    fn computes_recall_mrr_ndcg_and_forbidden_hits() {
        let r1 = evaluate_ranking(
            "P-017",
            &["P-017".into(), "other".into()],
            &["P-017".into()],
            &["P-071".into()],
            5,
        );
        assert_eq!(r1.recall_at_k, 1.0);
        assert_eq!(r1.reciprocal_rank, 1.0);
        assert_eq!(r1.ndcg_at_k, 1.0);
        assert_eq!(r1.forbidden_hits, 0);

        let r2 = evaluate_ranking(
            "oidc",
            &["P-071".into(), "D027".into()],
            &["D027".into(), "D010".into()],
            &["P-071".into()],
            5,
        );
        assert_eq!(r2.recall_at_k, 0.5);
        assert_eq!(r2.reciprocal_rank, 0.5);
        assert_eq!(r2.forbidden_hits, 1);

        let agg = aggregate_eval_metrics(&[r1, r2]);
        assert_eq!(agg.cases_evaluated, 2);
        assert!((agg.recall_at_k - 0.75).abs() < 1e-5);
        assert!((agg.mrr - 0.75).abs() < 1e-5);
        assert!((agg.forbidden_hit_rate - 0.5).abs() < 1e-5);
    }
}
