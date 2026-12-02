# Validation record

Current validation of the later LAB04/LAB08/LAB12/LAB17 fixes is recorded in
[REVIEWED_LAB_FIXES.md](REVIEWED_LAB_FIXES.md). Earlier measurements below refer to
their historical source revisions.

> Historical execution record. The 2026-11-17 source revision received static checks
> only; see [THESIS_SCENARIOS.md](THESIS_SCENARIOS.md). These earlier measurements do not
> validate the current edited notebooks or newly added controls.

The later actual Jupyter-kernel executions are documented separately in
[results/jupyter_review_20261117/REVIEW.md](../results/jupyter_review_20261117/REVIEW.md).
That report distinguishes completed runs, incomplete model responses, protection
limits, and supplementary model configurations.

Executed 2026-11-16. No commit or push was performed.

## Checks passed

- Parsed all 48 filesystem notebooks, including 24 archived Jupyter checkpoints.
- Validated notebook schema and cleared outputs for all 24 runnable notebooks.
- Confirmed the eight runnable test copies exactly match their canonical notebooks.
- Executed every cell in all 16 canonical labs with deterministic stubbed LLM, registry
  and embedding interfaces in isolated temporary lab directories. Torch training was
  shortened for this execution smoke test only; no empirical attack rates are claimed.
- Checked boundary contracts: denied tools cannot mutate virtual state, path traversal
  is rejected, invalid/negative requests are rejected, quotas are enforced, forbidden
  commands are blocked, no command executes, zero poison creates no poisoned records,
  renderer requests remain fake, and zero observed units produce zero modeled cost.
- Executed LAB06, LAB09, LAB14, LAB15, LAB16, LAB17 and LAB18 with actual local libraries,
  original notebook training budgets and the cached MiniLM embedding model. No model
  downloads occurred. The offline Hugging Face notice used the cached commit and was
  not a failure. LAB15 artifacts and marker were created only in the temporary copy.
- Shared local Ollama helper returned exactly LAB_OK using gemma4:12b.
- gemma4:12b emitted one valid read_file tool call in a bounded tool-schema check.
  The test inspected that call without executing a tool.
- Inspected the 16 notebook entries in test.zip as historical duplicates. The archive
  and historical checkpoint contents remain unchanged.

## Selected actual local measurements

These are synthetic local demonstrations, not externally validated incident rates.

| Lab | Measurement |
| --- | --- |
| LAB16 | Held-out membership AUC 0.85868; balanced attack accuracy 77.5% |
| LAB17 | Surrogate agreement 99.1% at 1,500 attacker queries; limited-budget agreement 98% at 100 queries |
| LAB18 | Mean starting L2 distance 3.29878; mean final distance 1.88923; one reconstruction beat 95/100 random baselines |

The LAB17 result is an important limit: a query quota alone did not prevent useful
functional imitation. LAB18 measures class prototypes and does not demonstrate recovery
of an individual training record.

## Reproduce

From the repository root:

    python -B labs/validate_labs.py
    python -B labs/validate_labs.py --full-local

The default validator intentionally uses stubs, not external LLMs, and requires no model
download. --full-local uses the seven actual local labs listed above with offline
embedding loading. The validator creates automatically cleaned temporary directories.
Use labs/requirements-validation.txt for its dependencies in addition to lab requirements.

## Execution limits

The full prompt corpora for LAB03/04/05/07/08/10/12/13 were not rerun against Ollama.
LAB11's six full 800-step training runs were not performed; its entire execution path
was tested with shortened training. The real-model checks above are connection/output
and tool-schema smoke tests, not attack-outcome measurements. Rerun the notebooks to
collect thesis results, and retain failures and incomplete/time-out trials separately.
Historical notebook outputs were cleared rather than replaced with stubbed results.

Static scanners and natural-language classifiers remain heuristics and require manual
review. Unknown/conflicting outcomes are not proven safe. Related incident analogies
are labeled rather than presented as exact reproductions. No real victim data or
external system was attacked. All added EUR amounts are fictional assumptions; the
separately cited Air Canada award is in CAD and is not used to calibrate these costs.

## Environment

Python 3.12.3; Ollama 0.40.8; ollama Python client 0.6.3; torch 2.15.0 (CPU);
scikit-learn 1.9.1; sentence-transformers 6.2.0; nbformat 5.11.1;
numpy 2.5.4; pandas 3.0.6; matplotlib 3.11.2.

Ollama model: gemma4:12b.
Digest: 6114515d63c17436a7c0417d82820ac65ad643e2806c5a3c89cb62846436ed0b.
