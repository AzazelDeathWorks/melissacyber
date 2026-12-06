//! Formal state encoding (T8): the coordinator's world model as a
//! compact structured digest derived from the knowledge graph — coverage
//! matrix, verified ledger, frontier — instead of transcript piles that
//! explode context. Deterministic: same graph, same encoding, byte for
//! byte. Solvers receive it so they chain on what is known instead of
//! re-deriving it (and burning budget re-testing the tested).

use aegis_kg::{KnowledgeGraph, NodeKind};
use aegis_validate::FindingClass;
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// One cell of the coverage matrix: what happened to (endpoint, class).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Cell {
    Untested,
    Tested,
    Verified,
}

impl Cell {
    fn glyph(&self) -> &'static str {
        match self {
            Cell::Untested => "-",
            Cell::Tested => "tested",
            Cell::Verified => "VERIFIED",
        }
    }
}

#[derive(Debug, Default)]
pub struct StateEncoding {
    /// url -> class -> cell — BTreeMaps throughout: iteration order is
    /// sorted, so encodings are deterministic across runs.
    pub coverage: BTreeMap<String, BTreeMap<String, Cell>>,
    /// compact verified ledger lines: "class url param (severity)"
    pub verified: Vec<String>,
    /// endpoints with at least one untested class — the frontier
    pub frontier: Vec<String>,
}

/// Build the encoding from the KG. `tested` carries (class,url,param)
/// keys the engagement already swept; verified findings come from the
/// collector snapshot. Bounded: at most `max_endpoints` endpoints by
/// verified-first ordering — the digest must stay small enough to be
/// read, not just written.
pub fn encode_state(
    kg: &KnowledgeGraph,
    tested: &std::collections::HashSet<String>,
    verified: &[(FindingClass, String, String, String)], // class,url,param,severity
    max_endpoints: usize,
) -> StateEncoding {
    let mut out = StateEncoding::default();

    // verified ledger + coverage seeds
    for (class, url, param, sev) in verified {
        let cls = format!("{class:?}").to_lowercase();
        out.verified
            .push(format!("{cls} {url} param={param} ({sev})"));
        out.coverage
            .entry(url.clone())
            .or_default()
            .insert(cls, Cell::Verified);
    }

    // endpoint coverage from KG + tested set
    for n in kg.nodes().filter(|n| n.kind == NodeKind::Endpoint) {
        let Some(url) = n.data["url"].as_str() else {
            continue;
        };
        let entry = out.coverage.entry(url.to_string()).or_default();
        for key in tested {
            // variant::seen_key format: "class|url|param" (lowercased) —
            // pipe-separated precisely because URLs contain colons.
            let mut parts = key.splitn(3, '|');
            let (Some(cls), Some(u), Some(_p)) = (parts.next(), parts.next(), parts.next()) else {
                continue;
            };
            if u == url.to_lowercase() {
                entry.entry(cls.to_string()).or_insert(Cell::Tested);
            }
        }
    }

    // Rank the existing verified frontier before untested report-only rows.
    let mut fr: Vec<(usize, String)> = vec![];
    for (url, cells) in &out.coverage {
        if out.verified.iter().any(|v| v.contains(url.as_str())) {
            fr.push((0, url.clone()));
        } else if cells.is_empty() || cells.values().any(|cell| *cell == Cell::Untested) {
            fr.push((1, url.clone()));
        }
    }
    fr.sort();
    out.frontier = fr.into_iter().take(max_endpoints).map(|(_, u)| u).collect();
    out.coverage = out.coverage.into_iter().take(max_endpoints * 2).collect();
    out
}

/// Render compactly — the prompt-injectable form. Sized for a small
/// fraction of context, never the whole transcript's worth.
pub fn render(enc: &StateEncoding) -> String {
    render_with_frontier(enc, enc.frontier.iter())
}

pub(crate) fn render_for_solver(enc: &StateEncoding) -> String {
    render_with_frontier(
        enc,
        enc.frontier
            .iter()
            .filter(|url| enc.verified.iter().any(|v| v.contains(url.as_str()))),
    )
}

fn render_with_frontier<'a>(
    enc: &StateEncoding,
    frontier: impl Iterator<Item = &'a String>,
) -> String {
    let mut s = String::from("ENGAGEMENT STATE (structured digest — trust this over memory):\n");
    if !enc.verified.is_empty() {
        let _ = writeln!(s, "VERIFIED:");
        for v in &enc.verified {
            let _ = writeln!(s, "  {v}");
        }
    }
    if !enc.coverage.is_empty() {
        let _ = writeln!(s, "COVERAGE:");
        for (url, cells) in enc.coverage.iter().take(12) {
            let row: Vec<String> = cells
                .iter()
                .filter(|(_, c)| **c != Cell::Untested)
                .map(|(k, c)| format!("{k}:{}", c.glyph()))
                .collect();
            if !row.is_empty() {
                let _ = writeln!(s, "  {url} [{}]", row.join(" "));
            }
        }
    }
    let mut frontier = frontier.take(8).peekable();
    if frontier.peek().is_some() {
        let _ = writeln!(s, "FRONTIER (do not retest what VERIFIED already covers):");
        for f in frontier {
            let _ = writeln!(s, "  {f}");
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untested_endpoint_appears_in_report_frontier_but_not_solver_prompt() {
        let url = "http://example.com/untested";
        let mut kg = KnowledgeGraph::default();
        kg.add_node(aegis_kg::Node {
            id: uuid::Uuid::new_v4(),
            kind: NodeKind::Endpoint,
            label: "untested".into(),
            data: serde_json::json!({"url": url}),
            provenance: None,
        });
        let enc = encode_state(&kg, &Default::default(), &[], 10);
        assert_eq!(enc.frontier, [url]);
        assert!(render(&enc).contains(url));
        assert!(!render_for_solver(&enc).contains(url));
        assert!(encode_state(&kg, &Default::default(), &[], 0)
            .frontier
            .is_empty());
    }

    #[test]
    fn encoding_is_deterministic() {
        let kg = KnowledgeGraph::default();
        let tested: std::collections::HashSet<String> = [
            "sqli|http://t/item|id".to_string(),
            "xss|http://t/search|q".to_string(),
        ]
        .into();
        let verified = vec![(
            FindingClass::Sqli,
            "http://t/item".to_string(),
            "id".to_string(),
            "high".to_string(),
        )];
        let a = encode_state(&kg, &tested, &verified, 10);
        let b = encode_state(&kg, &tested, &verified, 10);
        assert_eq!(render(&a), render(&b), "same inputs, same bytes");
    }

    #[test]
    fn verified_cell_wins_over_tested() {
        let kg = KnowledgeGraph::default();
        let tested: std::collections::HashSet<String> =
            ["sqli|http://t/item|id".to_string()].into();
        let verified = vec![(
            FindingClass::Sqli,
            "http://t/item".to_string(),
            "id".to_string(),
            "high".to_string(),
        )];
        let enc = encode_state(&kg, &tested, &verified, 10);
        assert_eq!(
            enc.coverage["http://t/item"]["sqli"],
            Cell::Verified,
            "verification outranks mere testing"
        );
        let r = render(&enc);
        assert!(r.contains("VERIFIED"));
        assert!(r.contains("sqli"));
    }

    #[test]
    fn render_stays_compact() {
        let kg = KnowledgeGraph::default();
        let tested: std::collections::HashSet<String> =
            (0..200).map(|i| format!("sqli|http://t/e{i}|p")).collect();
        let enc = encode_state(&kg, &tested, &[], 10);
        let r = render(&enc);
        assert!(
            r.len() < 4096,
            "digest must stay prompt-sized, got {}",
            r.len()
        );
    }
}
