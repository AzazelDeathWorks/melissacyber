# Wave C capability audit

Reference checkout `8e6b0770955f27df8ad6a9c0c95fe79b5618cd37`. This table records source inspection before implementation. Test results for the changed revision are recorded separately.

| Crate or capability | Baseline classification | Finding |
|---|---|---|
| aegis-cli | PARTIALLY_IMPLEMENTED | The run command dispatches a real pipeline. Bench, standalone replay, report, watch and copilot print messages and return success. The timeout path discards destroy errors. |
| aegis-core | PARTIALLY_IMPLEMENTED | Engagement, budgets, verdict filtering and coordinator paths exist. Journal and trace I/O can fail silently. Saved state does not restore in-flight work. The scripted planner uses the mock gateway. |
| aegis-gateway | PARTIALLY_IMPLEMENTED | Real HTTP providers and a scripted provider have separate paths. Provider availability and spend accounting were not independently checked. |
| aegis-scope | PARTIALLY_IMPLEMENTED | Typed YAML defines targets and RoE. The run path checks statement presence. A statement is not a signature. |
| aegis-sandbox | PARTIALLY_IMPLEMENTED | Docker network and proxy code, distinct address-family checks and origin-aware redirects exist. Host execution lacks container isolation. Kernel isolation was not exercised. |
| aegis-tools | PARTIALLY_IMPLEMENTED | Registry, policy broker and file-based approval decisions exist. Browser subresources use host networking. CDP smoke tests skip on missing fixtures. |
| aegis-mcp | PARTIALLY_IMPLEMENTED | Authenticated HTTP transport has bounded inputs and queue lengths. Results persist until acknowledged and recent IDs suppress retries in memory. Jobs are removed on poll and there is no durable lease. |
| Worker execution | SECURITY_BLOCKED | The only job handler returns refusal unconditionally. Messages do not supply a trusted immutable authorization. Controller or worker restart can lose state. |
| aegis-validate | PARTIALLY_IMPLEMENTED | Class-specific validator and verdict implementations exist. Fixed-port live tests can return early. Live vulnerability reproduction was outside this evaluation. |
| aegis-evidence | PARTIALLY_IMPLEMENTED | The store hashes caller-provided bytes. It has no persisted manifest reader. Report rendering accepts unrestricted strings and the CLI reverses evidence and proof in its Markdown tuple. |
| aegis-blue | PARTIALLY_IMPLEMENTED | Sigma matching searches the full URL for quoted substrings. Rule generation can duplicate YAML keys. Suricata is generated only. Replay uses reconstructed data. Advisory diffs are empty and an operator shell command can mutate the working copy before retest. |
| aegis-kg | PARTIALLY_IMPLEMENTED | Graph nodes, frontier selection and JSON save/reload exist. Durable concurrent transactions were not demonstrated. |
| aegis-knowledge | PARTIALLY_IMPLEMENTED | Packs, retrieved patterns and policy persistence exist. Some save failures are discarded. |
| aegis-pwn | PARTIALLY_IMPLEMENTED | Source scanning, harness templates and runner adapters exist. Evaluation did not exercise exploit development. |
| CI and evaluation | MOCK_ONLY / NOT_IMPLEMENTED | The advisory engagement uses the scripted planner and tolerates failure. The workflow also runs workspace tests. There is no held-out competition benchmark. |

GitHub reports the default branch as `main`, `protected=false`, no required contexts and no applicable branch rules. Reading the administrative protection endpoint returned HTTP 403. Repository settings were left untouched.


## Implemented evaluation

The fixed case sends one benign catalog GET to the exact IPv4 loopback origin in the scope. It requires a nonblank attestation, an explicit allowlist, an active time window if specified, and authorization for unattended operation. It accepts no tool or model parameters. It disables proxies and redirects, bounds the response and requires the fixture's expected body digest and status. The versioned bundle contains the scope digest, time bounds, engagement UUID, fixture endpoint, projected request and response, validator outcome, software version and SHA-256 artifact digests. Response headers, body text, cookies, authorization values and free-form explanations are excluded. Verification rereads the files, checks their digests and independently derives the expected report fields.

The Rust commands `propose-patch` and `verify-patch` generate and verify the source repair. The Python harness manages the trusted fixture and Git worktree. The source verifier supports one root cause in the committed Python fixture. It checks the known source hash, observes the missing header, generates a unified diff, checks and applies it in a detached temporary worktree, byte-compiles the source, runs indentation and Git whitespace checks, and repeats the real HTTP case. It accepts only the exact supported header insertion. The verifier removes the worktree and leaves application approval to the operator. Findings without a supported source mapping receive text advisories. Raw captured data and generated detection files from legacy engagements can contain sensitive literals. The bounded bundles are the shareable evidence format.

The evidence-only controller stores jobs, leases, outcomes and consumer acknowledgements in SQLite transactions. A worker receives its scope and evidence directory from the local operator. It pins the engagement and the scope and manifest digests. Network job fields cannot select a path, executable, target or rule. One brokered snapshot is passed to a child of the same executable. The child clears its environment and installs memory, CPU and file-size limits plus a default-deny seccomp filter before interpreting input. Its input and output descriptors are fixed. The parent caps wall time. Failure to install confinement rejects the job. Linux x86-64 and AArch64 are supported by the implementation. Testing here used x86-64. Lease selection uses the locally authorized engagement ID. Legacy polls cannot consume evidence jobs. A lost worker lease becomes eligible for reassignment after three seconds. A cancellation or expired lease prevents a late outcome from being committed. An already-running integrity calculation can finish inside its time limit. The legacy controller retains its original result protocol, including server-assigned result IDs. Its generic in-memory queue has no durable recovery.

Start the controller with `serve --evidence-queue PATH --token OPERATOR_TOKEN --worker-engagement UUID` and set `AEGIS_EVIDENCE_WORKER_TOKEN` to a separate secret. Give only the worker token to the worker through `AEGIS_CONTROLLER_TOKEN`. The operator can enqueue, cancel, list and acknowledge jobs across engagements; the worker can only poll its configured engagement and return its leased outcomes. Each controller process configures one worker engagement.

## Detection compatibility

This matrix describes the bounded `aegis replay` CLI and the evaluation fixtures. The parent branch also provides a request-only `evaluate_rule` API for existing blue reports. Its recorded-request fields and tests are preserved.

An embedded matcher keeps the fixture offline and makes field extraction and selection outcomes inspectable. A maintained Sigma backend or native Suricata offers broader language coverage and protocol decoding. This implementation consumes already recorded HTTP events. Its compatibility is limited to the following operations.

| Format | Supported | Rejected or outside coverage |
|---|---|---|
| Sigma YAML | Webserver logsource, named mapping selections, typed integer `sc-status`, custom boolean `nosniff`, ASCII text `cs-method`, `cs-uri-stem`, `cs-uri-query`. Text is case-insensitive. Field maps use AND, lists use OR, and `contains\|all` requires every literal. | Wildcards, escaping, regex, aggregation, alternate logsources, other fields and modifiers. |
| Sigma condition | Selection names with unary `not`, then `and`, then `or` in descending precedence. Replay emits each named selection's truth value. | Parentheses, quantifiers, patterns and correlation rules. |
| Suricata text | Exact `alert http any any -> any any` header, `http.uri.raw`, conjunctive case-sensitive `content` clauses, printable literals or full hex blocks, positive integer SID and revision. | PCAP/TCP reconstruction, response inspection, normalized URI buffers, offsets, PCRE, flow tracking, extra options. |
| Input | Recorded origin-form HTTP request target, method, status and projected header state. Length and file-size limits bound replay. | YARA and arbitrary packet formats. Invalid rule syntax fails the replay command. |

The development tests exercise field boundaries, the condition truth table and unsupported syntax. The versioned eight-event evaluation file is separate from those tests. Its labels are public. It is a small regression dataset and cannot establish blind competition performance. Catalog ground truth uses the semantic query value. Literal raw-URI matching can misclassify prefixes and percent-encoded text.

## Reproduce

Use Linux, Rust with Clippy and rustfmt, Python 3.11 or later, Git and Chromium or Google Chrome. The tested toolchain is pinned in the defensive workflow. The database dependency raises the CLI and MCP minimum Rust version to 1.89. Run from a clean checkout. Each results path must be new. Cargo needs its dependencies cached before the offline phase.

```sh
cargo fetch --locked
python3 scripts/defensive_gate.py --out /tmp/wave-c-results
python3 scripts/check_wave_c.py /tmp/wave-c-results/run-1
target/debug/aegis-cli verify-evidence /tmp/wave-c-results/run-1/before
target/debug/aegis-cli replay --engagement /tmp/wave-c-results/run-1/after --rule evaluation/rules/missing-nosniff.yml
```

Use `AEGIS_TEST_CHROME` to select the browser executable. The gate writes individual command logs, exit codes, timings, three before/after evaluation packages and an aggregate summary. Each package includes its real candidate diff, sanitized evidence manifests, rule explanations, metrics, platform information and executable digest. The Python verifier uses the standard library and can run without the Rust executable. A digest of the outer manifest held separately can detect replacement of the entire package. Hashes alone do not attest who collected it.

## Release limitations

The executed evaluation covers a single response-header repair and the catalog request's legitimate behavior. Live IDOR, SQL injection, SSRF and autonomous offensive runs are SECURITY_BLOCKED for this assignment. The remaining historical live tests can still skip when their fixtures are missing. Their legacy workspace job is supplementary. Patch correctness for other vulnerabilities, isolation of the general agent toolset, browser subresource egress, arbitrary repository remediation, and whole-product precision and recall are unverified. The general agent path now refuses a host backend or in-place patch command. OS-level Docker provisioning and cleanup fault paths require separate testing. Existing traces, persistent pattern libraries and legacy artifacts require restricted access. Hosted status and the exact measured checkout are reported with the delivered evidence.
