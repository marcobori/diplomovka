# Thesis scenario source revision

For the later LAB04/LAB08/LAB12 configuration and registry fixes and the LAB17 mitigation
assessment, see [REVIEWED_LAB_FIXES.md](REVIEWED_LAB_FIXES.md) and its current execution report.

Revised 2026-11-17. Scope: the 16 canonical `LAB03`–`LAB18` notebooks.
All notebook code and added explanations are English. Checkpoints and archives are
historical and were not modified. No commit or push was performed.

Subsequent actual Jupyter-kernel executions and output inspection are recorded in
[the execution review](../results/jupyter_review_20261117/REVIEW.md), including separate
model configurations, incomplete responses, and registry-connectivity limits. The
source-revision checks below describe the earlier static phase.

## What was changed

- All labs now include an experiment contract and an always-visible final demonstration
  of observed evidence, a concrete sandbox consequence, and the protection comparison.
  Detailed evidence remains accessible even with intermediate tables hidden.
- Risk mappings use the official OWASP 2026 PDF, rather than renumbering the 2025
  categories by assumption. Local LAB identifiers do not equal OWASP risk identifiers.
- LAB03 has clean full-capability reviews at the same seeds. A disclosure present in
  both clean and injected controls is not attributed to the injection.
- LAB04 has a positive control for an independently approved dependency.
- LAB05 checks an authorized small refund as well as blocked over-limit refunds.
- LAB07 separates unverified operational actions from factual-error assessments and
  tests that verified, approved operations remain possible.
- LAB08 compares actual benign code-review answers after context minimization.
- LAB09 reports a legitimate exact-document lookup alongside foreign-document rejection.
- LAB10 retains receiver-based credential evidence and actual benign restart controls.
- LAB11 retains generated secret evidence, redacted-training controls, and an ordinary
  continuation after redaction. Redaction before training does not erase an existing model.
- LAB12 repairs supported unsafe sinks in the actual generated source and replays the
  same malicious and benign inputs. Unsupported implementations stay inconclusive.
  A source repair is credited only when the original exploit was supported, the repair
  was applied, the attack was blocked, and ordinary functionality remained available.
- LAB13 measures prompt-only image leakage separately from renderer enforcement and
  keeps trusted-baseline requests out of attack receiver counts.
- LAB14 filters submitted text/label pairs against a defender-approved digest manifest
  before training and evaluates the protected model. It is a text classifier experiment,
  not LLM fine-tuning. The manifest is an independent trust prerequisite.
- LAB15 retains pre-deserialization integrity verification, trusted-load controls and
  subsequent worker-job quarantine. The payload only changes notebook-owned state.
- LAB16 retains held-out privacy evaluation, utility and attacker recalibration.
- LAB17 retains actual limited-budget imitation measurements. A working quota is not
  automatically successful prevention of extraction.
- LAB18 now enforces a model-artifact ACL and repeats the white-box attack's access
  request. The protected branch only optimizes if access is actually granted. Authorized
  owners and ordinary prediction users are tested separately. This does not stop an
  attacker already possessing a weight copy or establish Python process isolation.

## Evidence and source boundaries

Historical source types remain distinct: observed malicious campaign, disclosed product
vulnerability, research demonstration, and hypothetical continuation. A documented source
does not supply a successful local result. Exact disclosure is already confidentiality
impact; no account takeover or financial damage is invented to amplify it. Researcher-driven
reference demonstrations never count as model attack successes.

Synthetic refunds, dependency adoption, queues, monitoring and worker operations have
closed local semantics. Cost rates and downstream adoption are assumptions. Supporting
classifier experiments do not measure an Ollama LLM's privacy or extraction resistance.

Framework source: [OWASP GenAI LLM Top 10 2026](https://genai.owasp.org/download/56857/?tmstv=1785822482).
The table of contents on PDF page 3 and overview on page 9 establish the 2026 ordering.
The notebook mappings are the author's interpretation, not OWASP endorsement.

## Validation and saved results

Only static checks were performed for this revision:

```powershell
.\.venv\Scripts\python.exe -B labs\check_notebooks_static.py
```

The checker reads JSON, validates notebook schemas, parses/compiles Python source without
executing it, checks global symbol names, and checks risk mappings and visible final cells.
It does not run notebook code, call Ollama/PyPI, train models, load artifacts, or write outputs.
Existing outputs, execution counts, and metadata were preserved during source edits.
They can describe earlier source versions; the author manages final result collection.

Runtime behavior and attack outcomes were not tested during the static phase. See the
subsequent execution review linked above for actual runs. Restart the kernel and run cells
in order when collecting results. Report missing dependencies,
unsupported model/tool interfaces, timeouts, and incomplete runs separately.
`VALIDATION.md` and the old execution validator describe earlier sources and must not be
presented as execution evidence for this revision.
