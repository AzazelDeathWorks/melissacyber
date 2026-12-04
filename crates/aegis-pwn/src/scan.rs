//! Static sink scan — the program-analysis half of the fusion (AIxCC /
//! Atlantis pattern): before fuzzing anything, rank WHERE the dangerous
//! sinks are so coverage-guided effort lands on code that can actually
//! corrupt memory or reach injection. Pure deterministic analysis — no
//! model opinion involved.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum SinkKind {
    /// Unbounded memory copy / write — classic corruption primitive.
    MemoryUnsafe,
    /// Command execution with possible interpolation.
    CommandExec,
    /// Format string as the format argument itself.
    FormatString,
    /// Deserialization of attacker-controlled data.
    Deserialization,
    /// SQL / query construction by concatenation.
    QueryConcat,
}

impl SinkKind {
    pub fn severity_rank(&self) -> u8 {
        match self {
            SinkKind::MemoryUnsafe => 5,
            SinkKind::CommandExec => 4,
            SinkKind::FormatString => 4,
            SinkKind::Deserialization => 3,
            SinkKind::QueryConcat => 3,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SinkHit {
    pub file: PathBuf,
    pub line: usize,
    pub kind: SinkKind,
    pub pattern: String,
    pub snippet: String,
    pub language: String,
}

/// (pattern, kind, languages) — deliberately the low-noise high-severity
/// subset; a scanner that pages the operator with noise is worse than
/// none.
const PATTERNS: &[(&str, SinkKind, &[&str])] = &[
    (
        "strcpy(",
        SinkKind::MemoryUnsafe,
        &["c", "cpp", "cc", "h", "hpp"],
    ),
    (
        "strcat(",
        SinkKind::MemoryUnsafe,
        &["c", "cpp", "cc", "h", "hpp"],
    ),
    (
        "gets(",
        SinkKind::MemoryUnsafe,
        &["c", "cpp", "cc", "h", "hpp"],
    ),
    (
        "memcpy(",
        SinkKind::MemoryUnsafe,
        &["c", "cpp", "cc", "h", "hpp"],
    ),
    (
        "system(",
        SinkKind::CommandExec,
        &["c", "cpp", "cc", "h", "hpp", "py", "php"],
    ),
    (
        "popen(",
        SinkKind::CommandExec,
        &["c", "cpp", "cc", "h", "hpp"],
    ),
    ("os.system(", SinkKind::CommandExec, &["py"]),
    ("subprocess.call(", SinkKind::CommandExec, &["py"]),
    ("exec(", SinkKind::CommandExec, &["py", "php"]),
    ("eval(", SinkKind::CommandExec, &["py", "php", "js", "ts"]),
    ("printf(user", SinkKind::FormatString, &["c", "cpp", "cc"]),
    (
        "sprintf(",
        SinkKind::FormatString,
        &["c", "cpp", "cc", "h", "hpp"],
    ),
    ("pickle.loads(", SinkKind::Deserialization, &["py"]),
    ("yaml.load(", SinkKind::Deserialization, &["py"]),
    ("unserialize(", SinkKind::Deserialization, &["php"]),
    ("ObjectInputStream", SinkKind::Deserialization, &["java"]),
    (
        "execute(\"SELECT",
        SinkKind::QueryConcat,
        &["py", "js", "ts", "java"],
    ),
    (
        "+ \"SELECT",
        SinkKind::QueryConcat,
        &["py", "java", "js", "ts", "go"],
    ),
];

fn ext_of(p: &Path) -> String {
    p.extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}

const SCAN_EXTS: &[&str] = &[
    "c", "cpp", "cc", "h", "hpp", "py", "php", "js", "ts", "java", "go", "rs",
];

/// Walk `root` (depth-capped, size-capped) and return sink hits ranked by
/// severity — most dangerous first.
pub fn scan_tree(root: &Path) -> Vec<SinkHit> {
    let mut hits = vec![];
    walk(root, root, 0, &mut hits);
    hits.sort_by(|a, b| {
        b.kind
            .severity_rank()
            .cmp(&a.kind.severity_rank())
            .then_with(|| a.file.cmp(&b.file))
    });
    hits
}

fn walk(root: &Path, dir: &Path, depth: usize, hits: &mut Vec<SinkHit>) {
    if depth > 8 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        let name = e.file_name().to_string_lossy().to_string();
        // never descend into build output or VCS — noise dominates signal
        if name.starts_with('.')
            || matches!(
                name.as_str(),
                "target" | "node_modules" | "vendor" | "dist" | "build"
            )
        {
            continue;
        }
        if p.is_dir() {
            walk(root, &p, depth + 1, hits);
        } else if SCAN_EXTS.contains(&ext_of(&p).as_str()) {
            scan_file(&p, hits);
        }
    }
}

fn scan_file(p: &Path, hits: &mut Vec<SinkHit>) {
    // cap file size: minified/generated megabyte blobs are not the target
    let Ok(meta) = std::fs::metadata(p) else {
        return;
    };
    if meta.len() > 512 * 1024 {
        return;
    }
    let Ok(content) = std::fs::read_to_string(p) else {
        return;
    };
    let lang = ext_of(p);
    for (lineno, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        // comments don't execute — `//` for c-style languages, `#` for
        // python/shell-style. A commented-out sink is not a sink.
        let is_comment = trimmed.starts_with("//") || (lang == "py" && trimmed.starts_with('#'));
        if is_comment {
            continue;
        }
        for (pat, kind, langs) in PATTERNS {
            if !langs.contains(&lang.as_str()) {
                continue;
            }
            if line.contains(pat) {
                hits.push(SinkHit {
                    file: p.to_path_buf(),
                    line: lineno + 1,
                    kind: kind.clone(),
                    pattern: pat.to_string(),
                    snippet: trimmed.chars().take(120).collect(),
                    language: lang.clone(),
                });
            }
        }
    }
}

/// One-line summary per file cluster — the coordinator-consumable form.
pub fn summarize(hits: &[SinkHit]) -> String {
    if hits.is_empty() {
        return "no dangerous sinks found".into();
    }
    let mut out = format!("{} sink(s):", hits.len());
    for h in hits.iter().take(12) {
        out.push_str(&format!(
            "\n  {:?} {}:{} `{}`",
            h.kind,
            h.file.display(),
            h.line,
            h.snippet
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_c_memory_sinks_ranked_first() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("vuln.c"),
            "void f(char* in){ char buf[16]; strcpy(buf, in); }\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("app.py"), "print('hello')\n").unwrap();
        let hits = scan_tree(dir.path());
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].kind, SinkKind::MemoryUnsafe);
        assert_eq!(hits[0].line, 1);
    }

    #[test]
    fn skips_build_dirs_and_comments() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("target")).unwrap();
        std::fs::write(dir.path().join("target/gen.c"), "strcpy(a,b)").unwrap();
        std::fs::write(dir.path().join("x.c"), "// strcpy in comment\n").unwrap();
        std::fs::write(dir.path().join("y.py"), "# os.system(x) — commented out\n").unwrap();
        let hits = scan_tree(dir.path());
        assert!(hits.is_empty(), "target/ and comments must not scan");
    }

    #[test]
    fn python_deserialization_detected() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("loader.py"),
            "import pickle\ndata = pickle.loads(raw)\n",
        )
        .unwrap();
        let hits = scan_tree(dir.path());
        assert!(hits.iter().any(|h| h.kind == SinkKind::Deserialization));
    }
}
