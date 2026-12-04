//! Harness generation: sink hit -> fuzz harness template. Deterministic
//! skeletons per language; the LLM hook fills in the target-function glue
//! (BYOK, documented) — the skeleton itself is never model output, so a
//! broken model can never produce a harness that pretends to test what
//! it doesn't.

use crate::scan::{SinkHit, SinkKind};

#[derive(Debug, Clone)]
pub struct Harness {
    pub language: String,
    pub filename: String,
    pub source: String,
    /// What the operator must fill in before this compiles.
    pub todo: String,
}

/// Generate a coverage-guided fuzz harness template for a sink hit.
pub fn harness_for(hit: &SinkHit) -> Option<Harness> {
    match hit.language.as_str() {
        "rs" => {
            let src = format!(
                "#![no_main]\nuse libfuzzer_sys::fuzz_target;\n\n// sink: {} ({}:{})\nfuzz_target!(|data: &[u8]| {{\n    if let Ok(s) = std::str::from_utf8(data) {{\n        // TODO: call the parsing path that reaches the sink\n        let _ = s;\n    }}\n}});\n",
                hit.pattern,
                hit.file.display(),
                hit.line
            );
            Some(Harness {
                language: "rust".into(),
                filename: "fuzz_target.rs".into(),
                source: src,
                todo: "wire the crate's parser entry point into the fuzz_target body".into(),
            })
        }
        "c" | "cpp" | "cc"
            if matches!(hit.kind, SinkKind::MemoryUnsafe | SinkKind::FormatString) =>
        {
            let src = format!(
                "// sink: {} ({}:{})\n#include <stdint.h>\n#include <stddef.h>\n#include <string.h>\n\nint LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {{\n    if (size == 0 || size > 4096) return 0;\n    char buf[4097];\n    memcpy(buf, data, size); buf[size] = 0;\n    /* TODO: pass buf into the function containing the sink */\n    (void)buf;\n    return 0;\n}}\n",
                hit.pattern,
                hit.file.display(),
                hit.line
            );
            Some(Harness {
                language: hit.language.clone(),
                filename: "fuzz_harness.c".into(),
                source: src,
                todo: "call the sink-bearing function with buf; build with afl-cc or clang -fsanitize=fuzzer,address".into(),
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn hit(lang: &str) -> SinkHit {
        SinkHit {
            file: PathBuf::from("x.c"),
            line: 3,
            kind: SinkKind::MemoryUnsafe,
            pattern: "strcpy(".into(),
            snippet: "strcpy(buf, in);".into(),
            language: lang.into(),
        }
    }

    #[test]
    fn c_sink_gets_libfuzzer_harness() {
        let h = harness_for(&hit("c")).unwrap();
        assert!(h.source.contains("LLVMFuzzerTestOneInput"));
        assert!(h.source.contains("size > 4096"), "input must be bounded");
        assert!(h.source.contains("\n    if (size"), "indentation preserved");
    }

    #[test]
    fn rust_sink_gets_cargo_fuzz_harness() {
        let h = harness_for(&hit("rs")).unwrap();
        assert!(h.source.contains("fuzz_target!"));
        assert!(h.source.contains("#![no_main]"));
    }

    #[test]
    fn unsupported_language_returns_none() {
        assert!(harness_for(&hit("py")).is_none());
    }
}
