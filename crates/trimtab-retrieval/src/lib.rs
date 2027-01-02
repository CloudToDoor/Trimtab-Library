//! # `trimtab-retrieval`
//!
//! Socle pur Rust de **Context Engineering & Retrieval v2** partagé entre
//! `Trimtab-Community` et `Trimtab-Enterprise` (D029, `Apache-2.0 OR MIT`,
//! `#![forbid(unsafe_code)]`, zéro dépendance C).
//!
//! - [`frontmatter`] : extraction déterministe du frontmatter YAML Markdown (`type`, `status`,
//!   `updated`, `supersedes`, `superseded_by`) et calcul du poids d'autorité documentaire.
//! - [`chunker`] : découpage Markdown par sections avec sous-chunks glissants sans perte,
//!   chevauchement maîtrisé, ignore les `#` dans les blocs de code, et conserve les lignes
//!   exactes (`start_line..=end_line`) ainsi que `section_path`.
//! - [`tokenizer`] : tokenisation d'identifiants techniques (`snake_case`, `camelCase`, `P-017`,
//!   `D027`, `TRIMTAB_*`) et construction sûre de requêtes SQLite FTS5.
//! - [`rrf`] : fusion déterministe *Reciprocal Rank Fusion* (RRF) lexical (BM25/FTS5) +
//!   vectoriel (cosinus) avec pondération d'autorité.
//! - [`evidence`] : modèle canonique de citation/preuve (`EvidenceCitation`) avec empreinte
//!   SHA-256 déterministe (signable PQC hybride côté Enterprise) et `KnowledgeTimeline`.
//! - [`eval`] : métriques d'évaluation retrieval (`Recall@k`, `MRR`, `NDCG@k`, taux de bruit).

#![forbid(unsafe_code)]

pub mod chunker;
pub mod eval;
pub mod evidence;
pub mod frontmatter;
pub mod rrf;
pub mod tokenizer;

pub use chunker::{
    chunk_markdown, excerpt_whole_words, ChunkConfig, MarkdownChunk, DEFAULT_MAX_CHUNK_CHARS,
    DEFAULT_OVERLAP_CHARS,
};
pub use eval::{aggregate_eval_metrics, evaluate_ranking, EvalCase, EvalCaseResult, EvalMetrics};
pub use evidence::{
    CitationSourceKind, EvidenceCitation, KnowledgeTimeline, ScoreBreakdown, TimelineStep,
};
pub use frontmatter::{
    compute_authority_weight, parse_frontmatter, DocStatus, FrontmatterMeta, ParsedMarkdown,
};
pub use rrf::{reciprocal_rank_fusion, FusedHit, RankedItem, RrfConfig, DEFAULT_RRF_K};
pub use tokenizer::{build_fts5_match_query, tokenize_identifiers, tokenize_query_terms};
