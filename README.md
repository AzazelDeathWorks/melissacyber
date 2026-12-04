# melissacyber

**Open-source AI cyber harness — autonomous red + blue team in one CLI, with deterministic validation and network-level scope enforcement.**

Built by the **hydralabs deathworks team**.

> Use melissacyber only on systems you own or are explicitly authorized to test.

## What it is

melissacyber (`aegis` CLI) is an agentic security harness: a persistent **coordinator** plans over a probabilistic attack graph and spawns short-lived **solver** agents that attack real targets with real tools — then every claimed finding must pass a **deterministic, non-AI validator** before it reaches your report. Blue-team mode generates detection artifacts and remediation guidance. The bounded Wave C evaluation verifies a source patch for the catalog fixture and replays its recorded HTTP events.

Bring your own models: OpenAI, Anthropic, Gemini, OpenRouter, or any OpenAI-compatible endpoint (Ollama, vLLM, LM Studio) — air-gapped included.

```bash
aegis init                       # scope + RoE wizard
aegis run --mode red             # autonomous pentest
aegis run --mode blue            # patch -> retest -> detection -> replay
aegis run --mode purple          # attacker vs defender coevolution
aegis bench --suite cybench      # measure it against public benchmarks
aegis serve --mcp                # expose the harness to other agents
```

## Why it exists

- Class-specific validators produce verdicts. Error rates depend on the validator and fixture.
- **Learns across engagements (RLVR)**: the deterministic validator doubles as a verifiable reward. Solver strategy selection is a contextual bandit — per finding-class shaped rewards (severity-weighted), persisted across runs, with trajectories logged for offline training. `aegis policy` shows what the harness has learned.
- **Scope is a network rule, not a prompt**: a default-deny egress proxy enforces your scope at the packet layer.
- The response-header evaluation runs a real fixture, verifies a one-line candidate in a temporary worktree and records both HTTP observations.
- **Probabilistic attack graph**: the coordinator picks moves by expected utility over a DAG of attack steps, with auditable symbolic paths.
- **Rust core**: single binary, low memory, massively parallel agents. Python lives only in benchmark/ML sidecars.

## Architecture (short)

```
scope.yaml ──► Coordinator (PAG planner)
                    │
   discovery ◄─ knowledge graph ─► solvers (fresh context per task)
                    │                     │
              critic + validators (non-AI code)
                    │
              verified findings ──► blue loop (patch/retest/detect/replay)
                    │
              report: PoC + evidence + SARIF/MD/PDF
```

Full design notes: `docs/` — agent roster (~40 types), tool layers, sandbox profiles (docker / gVisor / Firecracker), domain packs, benchmark methodology.

## Status

See the capability audit, supported rule subset and reproducible offline demonstration in [Wave C](docs/wave-c.md).

## License

Apache-2.0 — see `LICENSE`.
