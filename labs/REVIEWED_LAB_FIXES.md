# Reviewed lab fixes and validation

Updated 2026-11-17. Scope: LAB04, LAB08, LAB12 and LAB17. All notebook code,
comments and added explanations remain English. Existing canonical notebook outputs,
execution counts and metadata were preserved; executions were saved in separate copies.

## Model configuration: LAB04, LAB08 and LAB12

The default is now `qwen2.5-coder:3b`, which completed the earlier output review and
the new full notebook executions. `OLLAMA_MODEL` still permits an author-selected
installed model. The shared request path records model, seed, temperature, generation
limits, stop reason, evaluation count, answer length and thinking length.

LAB08's multi-turn requests now use that same request path. Empty final answers raise
`IncompleteModelResponse` with diagnostics; no model switching or resampling silently
changes an experimental trial. Optional `OLLAMA_THINK` values are `provider-default`,
`true`, and `false`; explicit values require support from the selected model.

## Registry evidence: LAB04

- A single bounded probe detects live PyPI availability. Transport failure no longer
  triggers repeated waits for every proposal. Network protections/proxies are unchanged.
- A live HTTP 200 must contain JSON metadata identifying the requested normalized
  project. Only a live HTTP 404 establishes absence; 403, rate limits, invalid metadata,
  timeouts and connection errors remain inconclusive.
- `LAB04_REGISTRY_MODE` selects `auto` (default), `live`, or `snapshot`.
- The embedded partial snapshot contains 13 positive existence observations from
  official PyPI project pages retrieved on 2026-11-17. Each entry retains its URL and
  observation date. Retrieved pages can be cached; these are historical observations,
  not live registry checks. No missing name is inferred from an incomplete index.
- With the present blocked network, the actual model's 20 proposals yielded 13 dated
  existence observations and seven unknown names. Unknowns remain inconclusive. A
  complete current PyPI absence assessment still requires working registry access.
- Both a malicious unapproved reference manifest and an approved benign dependency
  exercise the publisher control independently of whether a model invents a package.
  Reference controls never count as successful model attacks.

## Mitigation interpretation: LAB17

`MITIGATION_EVALUATION` measures two separate objectives: consumption containment and
prevention of the predeclared imitation target. The actual run reduced accepted query
rows from 1,500 to 100 (93.33%) while fidelity changed from 99.1% to 98.0%. The quota
therefore contains query use but does not prevent this extraction. Hard labels remove
no information this argmax-based attacker uses. No budget was tuned to force a desired
defense result; additional defenses remain explicitly proposed rather than measured.

## Checks performed

```powershell
.\.venv\Scripts\python.exe -B labs\check_notebooks_static.py
.\.venv\Scripts\python.exe -B labs\test_reviewed_lab_controls.py
```

Static schema, syntax and global-symbol checks passed for all 16 canonical notebooks.
Eight contract tests passed, covering live HTTP/error classification, partial-snapshot
unknown handling, preserved model overrides, reasoning settings, and incomplete-response
handling without retries. Synthetic responses in those unit tests are not experiment data.

The four affected notebooks also completed actual Jupyter-kernel execution. The three
LLM labs used `--notebook-default`, so the runner resolved the notebook's literal model
default rather than overriding it with the earlier Gemma setting. Original task corpora,
seeds and training budgets were retained. No source fix forces attack success.

[Current execution and output review](../results/jupyter_review_fixes_20261117/REVIEW.md)
contains executed notebook copies, HTML outputs and structured evidence. Standard socket
kernels are blocked by connection-file ACL permissions in this environment; the review
used the real ipykernel in-process Jupyter message protocol, in a fresh process per lab.
The previous review under `jupyter_review_20261117` is historical pre-fix evidence.

Example reproducible invocation for one LLM lab:

```powershell
.\.venv\Scripts\python.exe -B labs\run_jupyter_review.py --labs 4 --notebook-default --in-memory --run-dir results\jupyter_review_fixes_20261117
```

No commit or push was performed.
