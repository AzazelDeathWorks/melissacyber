//! aegis-pwn — program-analysis fusion (T3, the AIxCC/Atlantis pattern):
//! static sink scan ranks WHERE to look, harness generation produces the
//! coverage-guided fuzz target skeleton, cargo-fuzz/AFL++ wrappers run
//! the campaign, and crash triage dedupes deterministically. The LLM's
//! role is seed proposal and harness glue — never the verdict.

pub mod harness;
pub mod runner;
pub mod scan;

pub use harness::{harness_for, Harness};
pub use runner::{afl_run, cargo_fuzz_run, collect_crashes, FuzzCampaign, FuzzCrash};
pub use scan::{scan_tree, summarize, SinkHit, SinkKind};
