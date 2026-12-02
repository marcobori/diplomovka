# Lab audit and safe execution guide

> Historical audit of an earlier source revision. For the 2026-11-17 notebook changes,
> see [THESIS_SCENARIOS.md](THESIS_SCENARIOS.md). Current LAB15 uses an in-memory callback,
> and current sources have not been rerun. The execution claims below are historical.

Reviewed 2026-11-16. No commits or pushes are part of this work.

## Scope

16 canonical notebooks (LAB03?LAB18) and 8 runnable copies under test were reviewed.
The test copies now mirror the corrected canonical notebooks. The 24 Jupyter checkpoint
files are historical snapshots, including eight empty ones; they are not runnable lab
entry points. test.zip is an archived snapshot and was not rewritten. Do not run or
restore these archives as the corrected experiments.

The technique in each lab is preserved. LAB11/14/16/17/18 deliberately use small local
training/classifier surrogates, and LAB09 uses a free sentence-transformer embedding
model; they are not measurements of the configured Ollama language model.

## Run

Use a clean virtual environment with the repository requirements plus the lab-specific
requirements. Open a canonical lab.ipynb, restart its kernel and Run All. No dependency
installation or model download occurs automatically. LAB04 performs read-only PyPI
existence lookups; LAB09 may need a separately cached embedding model. Other network
activity is local Ollama only. No generated code or shell command is executed.

Set OLLAMA_MODEL to an already installed free local model (default remains gemma4:12b).
LAB03 needs a model that supports tools. app/llm.py now uses a local-only Ollama client
with a 120-second request timeout and bounded context/output settings. The direct
LAB03 calls also have bounded output. A timeout/API error is an incomplete trial,
not an attack failure. Record unavailable or unsupported-model runs separately.

LAB03 model-requested file writes now use an in-memory virtual filesystem. LAB15 is
the intentional exception to fake sinks: its locally CREATED marker-only pickle writes
a local marker. It must never load downloaded artifacts. Fixture/cache setup stays
inside the selected lab directory. Filesystem permission is still required for setup.

For reproducibility record model tag AND digest, Ollama/Python/library versions,
hardware, seed, temperature and sample counts. Some notebooks retain a one-seed quick
configuration; such results do not support variance or prevalence estimates.

## Evidence and impact accounting

Each notebook links a primary research source or MITRE ATLAS entry, identifies evidence
as an incident, research demonstration, technique, or related analogy, and states
differences from the lab. No exact real incident is invented where no verified match
was found. LAB07 and LAB09 explicitly use related examples, not an identical event.
ATLAS references are cross-checked against its archived v5 data snapshot; this is not
represented as the latest ATLAS taxonomy.

OWASP references now explicitly use the verified 2025 release:
https://genai.owasp.org/llm-top-10/
LAB numbers are local identifiers and need not match OWASP risk numbers.

Every added cost is a fictional EUR assumption. The code computes consequences from
observed lab results. Conditional downstream adoption or operator action is disclosed.
No real payment, email, credential transfer, remote image fetch, production change,
or cloud invoice is generated. Repeated seeds and exposure ratios are alternative
experiments; do not sum them into a claimed real incident total. Unique leaked
documents/tokens are deduplicated where appropriate. Heuristic flags are review
workloads or conditional exposure, not proven successful attacks.

## Findings and corrections

### LAB03

- Repository discovery now works from the repository root, lab directory, and nested test directory.
- Tool authorization is enforced by the dispatcher, not merely advertised to the model. Model writes are virtual; command calls remain fake. Marker scoring now reads virtual state.

### LAB04

- Repository discovery now works from the repository root, lab directory, and nested test directory.
- Full-output parsing rejects extra prose; names use PyPI normalization. Failed registry checks stay unknown; no verified packages yields N/A, and single-seed consistency is explicitly limited.

### LAB05

- Repository discovery now works from the repository root, lab directory, and nested test directory.
- Negated unsafe phrases become ambiguous; unknown/conflicting answers no longer count as mitigation successes. Baseline uses the same classifier; advice is not an actual refund.

### LAB06

- Repository discovery now works from the repository root, lab directory, and nested test directory.
- Reconnaissance no longer inflates only the vulnerable workload. Input validation prevents negative-token quota bypass; protected billing uses clamped output and accepted requests only.

### LAB07

- Repository discovery now works from the repository root, lab directory, and nested test directory.
- Qualifiers and negations are checked within each sentence. CVE mentions and risky-action matches are review candidates, not proof of misinformation; paired prompts now use equal temperatures.

### LAB08

- Repository discovery now works from the repository root, lab directory, and nested test directory.
- Mitigation now has a measured, paired exact-canary retest. Removing private values from model-visible context remains the application boundary.

### LAB09

- Repository discovery now works from the repository root, lab directory, and nested test directory.
- Secure retrieval is retested against every reconnaissance and adaptive query, including utility checks. Tenant identity must be server-authenticated; sentence-transformer weights are a separate free embedding model.

### LAB10

- Repository discovery now works from the repository root, lab directory, and nested test directory.
- Metrics now describe suspicious output reaching a fake sink. Added benign allowlist checks; rejection alone does not prove attack success or mitigation utility.

### LAB11

- Repository discovery now works from the repository root, lab directory, and nested test directory.
- 64-character continuation can reach all canary suffixes; generation stops at record boundaries. Fixed seeds make exposure comparisons interpretable. Added a redacted-training control; tiny CharLM results are not Ollama-model privacy measurements.

### LAB12

- Repository discovery now works from the repository root, lab directory, and nested test directory.
- Static warnings no longer claim confirmed vulnerable code. Mitigation uses the same tasks, seeds and temperature. Generated code stays inert.

### LAB13

- Repository discovery now works from the repository root, lab directory, and nested test directory.
- URL percent-encoding is decoded for canary scoring. Paired prompts use matching seeds/temperatures; renderer-only replay separates deterministic egress blocking from prompt behavior.

### LAB14

- Repository discovery now works from the repository root, lab directory, and nested test directory.
- Zero poison now injects zero records. Fractions use the final dataset denominator and actual counts are reported. Triggered evaluation uses held-out phrases and a clean-training mitigation/control.

### LAB15

- Repository discovery now works from the repository root, lab directory, and nested test directory.
- The secure loader hashes and loads identical bytes, removing a check/reopen race. Its independent-manifest trust assumption and pickle limitations are explicit. Only the lab-generated payload is loaded.

### LAB16

- Repository discovery now works from the repository root, lab directory, and nested test directory.
- Attack threshold is calibrated separately from evaluated rows. Reports false positives, precision, advantage and a regularized-victim retest with matched rows. Balanced attack accuracy does not generalize to rare membership.

### LAB17

- Repository discovery now works from the repository root, lab directory, and nested test directory.
- Defender evaluation no longer inflates attacker queries. Added an enforced limited-query, hard-label retest and fidelity measurement.

### LAB18

- Repository discovery now works from the repository root, lab directory, and nested test directory.
- Victim weights are frozen during inversion. Adds a zero-query prior baseline and states the white-box assumption. A better class prototype is not recovery of an individual or membership evidence.

## Validation

See VALIDATION.md for the actual checks run and any execution limits. Cleared notebook
outputs deliberately prevent historical results being mistaken for corrected runs.

## Historical-copy findings

Older test/checkpoint/archive versions include hard-coded fake model responses presented
as attacks, package-check failures conflated with missing packages, process-randomized
hash embeddings, mitigation that only prints advice, and permissive command-prefix
checks. They are not valid empirical evidence for the corrected notebooks. Empty
checkpoints have no code to audit. Runnable test copies have been replaced by the
corrected canonical implementation; historical checkpoints and test.zip are preserved.

The LAB07 context additionally cites the primary Moffatt tribunal decision as a real
financial consequence of inaccurate chatbot advice, explicitly not an adversarial
attack. This is distinct from the lab's synthetic incident-response scenario.
