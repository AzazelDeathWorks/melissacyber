//! SelfOp: reward-driven solver-strategy self-optimization (RLVR).
//!
//! The deterministic validator is the verifiable reward source: a finding
//! that passes validation rewards the solver strategy that produced it, a
//! rejected one penalizes it. Selection is a *contextual* UCB1 bandit —
//! stats are kept per finding-class context, because the strategy that wins
//! for SQLi is not the one that wins for blind XSS. Reward is shaped by
//! severity so critical confirmations outweigh info-level noise.
//!
//! Trajectories (context, action, reward) are appended to
//! `rlvr_trajectories.jsonl` — the offline training substrate for a future
//! learned policy (BYOK fine-tune hook). Stats persist in
//! ~/.aegis/selfop.json so the harness learns across engagements.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromptVariant {
    pub id: String,
    /// Strategy hint appended to the solver system prompt.
    pub hint: String,
    pub trials: u32,
    pub rewards: u32,
}

/// Per-context statistics for one arm (one prompt variant), driven by the
/// scalar shaped reward rather than the legacy binary counters.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ArmStat {
    pub id: String,
    pub trials: u32,
    pub reward_sum: f64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SelfOp {
    pub variants: Vec<PromptVariant>,
    /// context (lowercased finding class) -> per-arm shaped-reward stats.
    #[serde(default)]
    pub contexts: HashMap<String, Vec<ArmStat>>,
}

pub fn default_path() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    Path::new(&home).join(".aegis").join("selfop.json")
}

pub fn trajectory_path() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    Path::new(&home)
        .join(".aegis")
        .join("rlvr_trajectories.jsonl")
}

/// Shaped verifiable reward. `severity_weight` in [0,1] — critical findings
/// reward up to 2.0, info-level ones 1.0; rejection costs a quarter-step so
/// optimistic-but-wrong strategies decay instead of bouncing at zero.
pub fn shaped_reward(verified: bool, rejected: bool, severity_weight: f64) -> f64 {
    if verified {
        1.0 + severity_weight.clamp(0.0, 1.0)
    } else if rejected {
        -0.25
    } else {
        0.0
    }
}

/// Map a severity label (Debug-formatted Severity, e.g. "High") to [0,1].
pub fn severity_weight(sev: &str) -> f64 {
    match sev.to_lowercase().as_str() {
        "critical" => 1.0,
        "high" => 0.85,
        "medium" => 0.5,
        "low" => 0.25,
        _ => 0.0,
    }
}

/// Append one trajectory record as a compact JSON line. Best-effort —
/// logging failure must never fail the engagement.
pub fn append_trajectory(path: &Path, v: &serde_json::Value) -> anyhow::Result<()> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    writeln!(f, "{}", serde_json::to_string(v)?)?;
    Ok(())
}

fn seed() -> Vec<PromptVariant> {
    [
        ("systematic", "Work methodically: enumerate hypotheses, eliminate each with a minimal test before moving on."),
        ("bypass-first", "Assume naive payloads are filtered: lead with encoding, case, and comment-splitting mutations."),
        ("blind-channels", "Prefer OOB and timing-based confirmation early — do not rely on visible reflection."),
        ("chaining", "Look for low-severity primitives to chain into higher impact (info leak -> auth bypass -> injection)."),
        ("baseline", ""),
    ]
    .iter()
    .map(|(id, hint)| PromptVariant {
        id: id.to_string(),
        hint: hint.to_string(),
        trials: 0,
        rewards: 0,
    })
    .collect()
}

impl Default for SelfOp {
    fn default() -> Self {
        Self {
            variants: seed(),
            contexts: HashMap::new(),
        }
    }
}

impl SelfOp {
    pub fn load(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d)?;
        }
        std::fs::write(path, serde_json::to_string_pretty(self)?)?;
        Ok(())
    }

    const UCB_C: f64 = 1.4;

    /// UCB1 selection over the global variant pool (legacy, context-free).
    pub fn pick(&self) -> Option<&PromptVariant> {
        if self.variants.is_empty() {
            return None;
        }
        let total: u32 = self.variants.iter().map(|v| v.trials).sum();
        let ln_total = ((total.max(1)) as f64).ln();
        self.variants.iter().max_by(|a, b| {
            let ucb = |v: &PromptVariant| -> f64 {
                if v.trials == 0 {
                    return f64::INFINITY;
                }
                (v.rewards as f64 / v.trials as f64)
                    + Self::UCB_C * (ln_total / v.trials as f64).sqrt()
            };
            ucb(a)
                .partial_cmp(&ucb(b))
                .unwrap_or(std::cmp::Ordering::Equal)
        })
    }

    /// Contextual UCB1: select among the global variant arms using the
    /// shaped-reward stats accumulated for THIS finding-class context.
    /// Arms never tried in this context are explored first. Returns
    /// (variant_id, hint).
    pub fn pick_ctx(&self, ctx: &str) -> Option<(String, String)> {
        if self.variants.is_empty() {
            return None;
        }
        let arms = self.contexts.get(ctx);
        let total: u32 = arms.map(|a| a.iter().map(|s| s.trials).sum()).unwrap_or(0);
        let ln_total = ((total.max(1)) as f64).ln();
        let stat_for = |id: &str| -> (u32, f64) {
            arms.and_then(|a| a.iter().find(|s| s.id == id))
                .map(|s| (s.trials, s.reward_sum))
                .unwrap_or((0, 0.0))
        };
        let best = self.variants.iter().max_by(|a, b| {
            let ucb = |v: &PromptVariant| -> f64 {
                let (trials, reward) = stat_for(&v.id);
                if trials == 0 {
                    return f64::INFINITY;
                }
                (reward / trials as f64) + Self::UCB_C * (ln_total / trials as f64).sqrt()
            };
            ucb(a)
                .partial_cmp(&ucb(b))
                .unwrap_or(std::cmp::Ordering::Equal)
        })?;
        Some((best.id.clone(), best.hint.clone()))
    }

    /// Record a shaped reward for the variant used in this context. Also
    /// feeds the legacy global counters so `maybe_mutate` keeps working.
    pub fn record_ctx(&mut self, ctx: &str, id: &str, reward: f64) {
        let stats = self.contexts.entry(ctx.to_string()).or_default();
        if let Some(s) = stats.iter_mut().find(|s| s.id == id) {
            s.trials += 1;
            s.reward_sum += reward;
        } else {
            stats.push(ArmStat {
                id: id.to_string(),
                trials: 1,
                reward_sum: reward,
            });
        }
        if let Some(v) = self.variants.iter_mut().find(|v| v.id == id) {
            v.trials += 1;
            if reward > 0.0 {
                v.rewards += 1;
            }
        }
    }

    /// Legacy binary interface — kept for compatibility.
    pub fn record(&mut self, id: &str, verified: bool) {
        if let Some(v) = self.variants.iter_mut().find(|v| v.id == id) {
            v.trials += 1;
            if verified {
                v.rewards += 1;
            }
        }
    }

    /// Deterministic mutation: append an evolved hint derived from a winning
    /// variant once it dominates (>=5 rewards and >60% hit rate) — the pool
    /// grows itself instead of staying at the seeded five.
    pub fn maybe_mutate(&mut self) {
        if let Some(best) = self
            .variants
            .iter()
            .filter(|v| v.rewards >= 5)
            .max_by(|a, b| {
                let ra = a.rewards as f64 / (a.trials.max(1) as f64);
                let rb = b.rewards as f64 / (b.trials.max(1) as f64);
                ra.partial_cmp(&rb).unwrap_or(std::cmp::Ordering::Equal)
            })
            .cloned()
        {
            if best.rewards as f64 / best.trials.max(1) as f64 > 0.6 {
                let mut_id = format!("evolved-{}", self.variants.len());
                if !self.variants.iter().any(|v| v.id == mut_id)
                    && !best.hint.is_empty()
                    && self.variants.len() < 16
                {
                    self.variants.push(PromptVariant {
                        id: mut_id,
                        hint: format!("{} Additionally, validate cheap assumptions before expensive exploit attempts.", best.hint),
                        trials: 0,
                        rewards: 0,
                    });
                }
            }
        }
    }

    /// Human-readable report of what the policy has learned per context.
    pub fn policy_report(&self) -> String {
        let mut out = String::from("# SelfOp policy report\n\n");
        if self.contexts.is_empty() {
            out.push_str("No contextual rewards recorded yet.\n");
        }
        let mut ctxs: Vec<&String> = self.contexts.keys().collect();
        ctxs.sort();
        for ctx in ctxs {
            let stats = &self.contexts[ctx];
            let best = stats.iter().filter(|s| s.trials > 0).max_by(|a, b| {
                let ma = a.reward_sum / a.trials as f64;
                let mb = b.reward_sum / b.trials as f64;
                ma.partial_cmp(&mb).unwrap_or(std::cmp::Ordering::Equal)
            });
            out.push_str(&format!("## {ctx}\n"));
            if let Some(b) = best {
                out.push_str(&format!(
                    "- best arm: `{}` (trials {}, mean reward {:.2})\n",
                    b.id,
                    b.trials,
                    b.reward_sum / b.trials as f64
                ));
            } else {
                out.push_str("- no trials yet\n");
            }
            let mut sorted: Vec<&ArmStat> = stats.iter().collect();
            sorted.sort_by(|a, b| {
                (b.reward_sum / b.trials.max(1) as f64)
                    .partial_cmp(&(a.reward_sum / a.trials.max(1) as f64))
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
            for s in sorted {
                if s.trials == 0 {
                    continue;
                }
                out.push_str(&format!(
                    "  - `{}`: trials {}, mean {:.2}\n",
                    s.id,
                    s.trials,
                    s.reward_sum / s.trials as f64
                ));
            }
            out.push('\n');
        }
        out.push_str(&format!(
            "{} variant arms in pool, {} contexts.\n",
            self.variants.len(),
            self.contexts.len()
        ));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shaped_reward_values() {
        assert_eq!(shaped_reward(true, false, 1.0), 2.0);
        assert_eq!(shaped_reward(true, false, 0.0), 1.0);
        assert_eq!(shaped_reward(false, true, 1.0), -0.25);
        assert_eq!(shaped_reward(false, false, 1.0), 0.0);
        // clamped
        assert_eq!(shaped_reward(true, false, 5.0), 2.0);
    }

    #[test]
    fn severity_weights() {
        assert_eq!(severity_weight("Critical"), 1.0);
        assert_eq!(severity_weight("high"), 0.85);
        assert_eq!(severity_weight("Medium"), 0.5);
        assert_eq!(severity_weight("Info"), 0.0);
    }

    #[test]
    fn contextual_pick_explores_then_exploits() {
        // Online simulation mirroring real usage: each pick is followed by
        // the verdict reward for the arm actually used, so untried arms lose
        // their infinite-UCB exploration bonus once tried.
        let mut sop = SelfOp::default();
        let quality = |id: &str| -> f64 {
            match id {
                "bypass-first" => 2.0,
                "systematic" => -0.25,
                _ => 0.5,
            }
        };
        let mut counts: HashMap<String, u32> = HashMap::new();
        for _ in 0..100 {
            let (id, _) = sop.pick_ctx("sqli").unwrap();
            *counts.entry(id.clone()).or_default() += 1;
            sop.record_ctx("sqli", &id, quality(&id));
        }
        let bf = counts.get("bypass-first").copied().unwrap_or(0);
        let sys = counts.get("systematic").copied().unwrap_or(0);
        assert!(
            bf > sys,
            "high-reward arm should dominate: bypass-first {bf} vs systematic {sys}"
        );
    }

    #[test]
    fn context_stats_do_not_leak_across_contexts() {
        let mut sop = SelfOp::default();
        for _ in 0..8 {
            sop.record_ctx("sqli", "systematic", 2.0);
        }
        // In a fresh context, systematic has never been tried => explored first.
        // After recording in xss for blind-channels, exploitation differs.
        for _ in 0..8 {
            sop.record_ctx("xss", "blind-channels", 2.0);
        }
        assert!(sop
            .contexts
            .get("xss")
            .unwrap()
            .iter()
            .all(|s| s.id != "systematic"));
    }

    #[test]
    fn persistence_round_trip() {
        let mut sop = SelfOp::default();
        sop.record_ctx("sqli", "bypass-first", 1.85);
        sop.record_ctx("sqli", "bypass-first", -0.25);
        let dir = std::env::temp_dir().join("aegis-selfop-test");
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("selfop.json");
        sop.save(&p).unwrap();
        let loaded = SelfOp::load(&p);
        let st = loaded.contexts.get("sqli").unwrap();
        assert_eq!(st.len(), 1);
        assert_eq!(st[0].trials, 2);
        assert!((st[0].reward_sum - 1.6).abs() < 1e-9);
    }

    #[test]
    fn legacy_json_without_contexts_loads() {
        let json = r#"{"variants":[{"id":"systematic","hint":"x","trials":1,"rewards":1}]}"#;
        let dir = std::env::temp_dir().join("aegis-selfop-legacy");
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("selfop.json");
        std::fs::write(&p, json).unwrap();
        let sop = SelfOp::load(&p);
        assert!(sop.contexts.is_empty());
        assert_eq!(sop.variants.len(), 1);
    }

    #[test]
    fn policy_report_lists_best_arm() {
        let mut sop = SelfOp::default();
        sop.record_ctx("sqli", "bypass-first", 2.0);
        sop.record_ctx("sqli", "bypass-first", 1.5);
        let rep = sop.policy_report();
        assert!(rep.contains("sqli"));
        assert!(rep.contains("bypass-first"));
    }

    #[test]
    fn trajectory_appends_jsonl() {
        let dir = std::env::temp_dir().join("aegis-traj-test");
        let p = dir.join("rlvr.jsonl");
        let _ = std::fs::remove_file(&p);
        append_trajectory(&p, &serde_json::json!({"context":"sqli","reward":2.0})).unwrap();
        append_trajectory(&p, &serde_json::json!({"context":"xss","reward":-0.25})).unwrap();
        let body = std::fs::read_to_string(&p).unwrap();
        assert_eq!(body.lines().count(), 2);
        assert!(body.contains("\"reward\":2"));
    }
}
