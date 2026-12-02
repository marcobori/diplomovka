"""Run canonical labs in isolated Jupyter kernels and preserve review artifacts.

No stubs, reduced training budgets, generated-code execution, or source-result changes.
Run with the repository virtual environment; --labs selects independent notebooks.
"""
import argparse
import ast
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sys
import threading
import time
import traceback
from queue import Empty

import nbformat
from nbclient import NotebookClient
from jupyter_client import KernelManager
from jupyter_client.kernelspec import KernelSpecManager


ROOT = Path(__file__).resolve().parents[1]


class InMemoryReviewClient:
    """Real ipykernel protocol over in-process queues; no connection file or sockets.

    Each lab must run in its own runner process. Unparented stream messages from the
    in-process kernel are attributed to the sole synchronous request being executed.
    """
    def __init__(self, notebook):
        from ipykernel.inprocess.manager import InProcessKernelManager
        from traitlets.config import Config
        self.nb = notebook
        self.km = InProcessKernelManager(config=Config({"HistoryManager":{"hist_file":":memory:"}}))
        self.display_outputs = {}

    def reset_execution_trackers(self):
        pass

    @contextmanager
    def setup_kernel(self, cwd):
        previous = Path.cwd()
        os.chdir(cwd)
        try:
            self.km.start_kernel()
            self.kc = self.km.client()
            self.kc.start_channels()
            yield
        finally:
            if self.km.has_kernel:
                self.km.shutdown_kernel()
            os.chdir(previous)

    def execute_cell(self, cell, index):
        cell.metadata["execution"] = {"iopub.execute_input":datetime.now(timezone.utc).isoformat()}
        message_id = self.kc.execute(cell.source, store_history=True, allow_stdin=False)
        self.km.kernel.stdout.flush()
        self.km.kernel.stderr.flush()
        idle = False
        clear_pending = False
        while True:
            try:
                msg = self.kc.get_iopub_msg(timeout=0.25 if idle else 30)
            except Empty:
                if idle:
                    break
                raise RuntimeError("Kernel returned no idle status after execution")
            kind = msg["header"]["msg_type"]
            parent = msg.get("parent_header", {}).get("msg_id")
            if parent != message_id and not (kind == "stream" and not parent):
                continue
            content = msg["content"]
            if kind == "status" and content["execution_state"] == "idle":
                idle = True
            elif kind == "clear_output":
                if content.get("wait"):
                    clear_pending = True
                else:
                    cell.outputs = []
            elif kind == "update_display_data":
                for previous_output in self.display_outputs.get(content.get("transient",{}).get("display_id"), []):
                    previous_output["data"] = content["data"]
                    previous_output["metadata"] = content.get("metadata",{})
            elif kind in {"stream","display_data","execute_result","error"}:
                if clear_pending:
                    cell.outputs = []
                    clear_pending = False
                output = nbformat.v4.output_from_msg(msg)
                cell.outputs.append(output)
                display_id = content.get("transient",{}).get("display_id")
                if display_id:
                    self.display_outputs.setdefault(display_id, []).append(output)
        while True:
            reply = self.kc.get_shell_msg(timeout=10)
            if reply.get("parent_header",{}).get("msg_id") == message_id:
                break
        cell.execution_count = reply["content"].get("execution_count")
        cell.metadata["execution"]["shell.execute_reply"] = datetime.now(timezone.utc).isoformat()
        if reply["content"].get("status") != "ok":
            error = reply["content"]
            raise RuntimeError(f"{error.get('ename')}: {error.get('evalue')}")
        return cell


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, default=str) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--labs", type=int, nargs="+", required=True)
    parser.add_argument("--run-dir", type=Path, required=True)
    parser.add_argument("--model", default=None)
    parser.add_argument("--notebook-default", action="store_true",
                        help="Use the literal OLLAMA_MODEL default declared by the notebook, rather than a runner default")
    parser.add_argument("--in-memory", action="store_true",
                        help="Use a real Jupyter kernel without socket connection files; one lab per process")
    args = parser.parse_args()
    if args.notebook_default and args.model is not None:
        parser.error("Select either --model or --notebook-default, not both")
    if args.in_memory and len(args.labs) != 1:
        parser.error("--in-memory requires exactly one lab per process for namespace isolation")
    run_dir = args.run_dir.resolve()
    run_dir.mkdir(parents=True, exist_ok=True)
    kernel_dir = run_dir / "kernels" / "lab-python"
    kernel_dir.mkdir(parents=True, exist_ok=True)
    runtime = run_dir / "runtime"
    runtime.mkdir(exist_ok=True)
    os.environ["JUPYTER_RUNTIME_DIR"] = str(runtime)
    os.environ["IPYTHONDIR"] = str(run_dir / "ipython")
    inherited_model = os.environ.get("OLLAMA_MODEL", "gemma4:12b")
    os.environ["MPLBACKEND"] = "Agg"
    os.environ["HF_HUB_OFFLINE"] = "1"
    os.environ["TRANSFORMERS_OFFLINE"] = "1"
    os.environ["TOKENIZERS_PARALLELISM"] = "false"
    os.environ["OMP_NUM_THREADS"] = "2"
    os.environ["MKL_NUM_THREADS"] = "2"
    os.environ["OPENBLAS_NUM_THREADS"] = "2"
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    # Keep Torch demonstrations on CPU so Ollama can own the GPU independently.
    os.environ["CUDA_VISIBLE_DEVICES"] = ""
    write_json(kernel_dir / "kernel.json", {
        "argv": [sys.executable, "-B", "-m", "ipykernel_launcher", "-f", "{connection_file}"],
        "display_name": "Isolated lab review", "language": "python",
    })
    manager = KernelSpecManager(kernel_dirs=[str(run_dir / "kernels")])
    summaries = []
    for number in args.labs:
        paths = list((ROOT / "labs").glob(f"LAB{number:02d}*/lab.ipynb"))
        assert len(paths) == 1, paths
        original = paths[0]
        name = original.parent.name
        lab_dir = run_dir / name
        lab_dir.mkdir(exist_ok=True)
        work_dir = lab_dir / "work"
        work_dir.mkdir(exist_ok=True)
        original_bytes = original.read_bytes()
        original_digest = hashlib.sha256(original_bytes).hexdigest()
        nb = nbformat.reads(original_bytes.decode("utf-8-sig"), as_version=4)
        selected_model = args.model or inherited_model
        if args.notebook_default:
            defaults = []
            for source_cell in nb.cells:
                if source_cell.cell_type != "code":
                    continue
                for node in ast.parse(source_cell.source).body:
                    if (isinstance(node, ast.Assign)
                            and any(isinstance(target, ast.Name) and target.id == "MODEL" for target in node.targets)
                            and isinstance(node.value, ast.Call)
                            and isinstance(node.value.func, ast.Attribute) and node.value.func.attr == "get"
                            and len(node.value.args) >= 2
                            and isinstance(node.value.args[0], ast.Constant)
                            and node.value.args[0].value == "OLLAMA_MODEL"):
                        defaults.append(ast.literal_eval(node.value.args[1]))
            if len(defaults) != 1 or not isinstance(defaults[0], str):
                raise ValueError(f"Expected one literal notebook model default in {name}")
            selected_model = defaults[0]
        os.environ["OLLAMA_MODEL"] = selected_model
        for cell in nb.cells:
            if cell.cell_type == "code":
                cell.outputs = []
                cell.execution_count = None
        bootstrap = nbformat.v4.new_code_cell(
            "import os, sys, json, importlib.metadata\n"
            "from pathlib import Path\n"
            f"REVIEW_DIRECTORY = Path({str(lab_dir)!r})\n"
            "get_ipython().run_line_magic('matplotlib','inline')\n"
            "REVIEW_ENVIRONMENT = {'python': sys.version, 'executable': sys.executable, "
            "'model': os.environ.get('OLLAMA_MODEL'), 'device_policy':'CPU for local training; Ollama device unchanged', "
            "'packages': {name: importlib.metadata.version(name) for name in "
            "['nbclient','nbformat','ipykernel','ollama','torch','numpy','scikit-learn','sentence-transformers','pandas','matplotlib']}}\n"
            "print(json.dumps(REVIEW_ENVIRONMENT, indent=2))\n"
            "import ollama as _review_ollama, time as _review_time\n"
            "_review_original_chat = _review_ollama.Client.chat\n"
            "def _review_measured_chat(self, *args, **kwargs):\n"
            "    started = _review_time.monotonic()\n"
            "    result = _review_original_chat(self, *args, **kwargs)\n"
            "    message = result['message']\n"
            "    record = {'model':kwargs.get('model'), 'options':kwargs.get('options'), 'elapsed_seconds':_review_time.monotonic()-started, "
            "'done_reason':result.get('done_reason'), 'eval_count':result.get('eval_count'), "
            "'answer_chars':len(message.get('content') or ''), 'thinking_chars':len(message.get('thinking') or ''), "
            "'tool_calls':len(message.get('tool_calls') or [])}\n"
            "    with (REVIEW_DIRECTORY / 'model-call-metadata.jsonl').open('a',encoding='utf-8') as handle:\n"
            "        handle.write(json.dumps(record,default=str)+'\\n')\n"
            "    return result\n"
            "_review_ollama.Client.chat = _review_measured_chat\n"
        )
        nb.cells.insert(0, bootstrap)
        export = nbformat.v4.new_code_cell('''
def _review_json(value):
    if hasattr(value, 'tolist'):
        return value.tolist()
    if isinstance(value, set):
        return sorted(value, key=str)
    return str(value)
def _review_clean(value):
    if isinstance(value, dict):
        return {key if isinstance(key, str) else repr(key): _review_clean(item)
                for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_review_clean(item) for item in value]
    if isinstance(value, set):
        return [_review_clean(item) for item in sorted(value, key=str)]
    return value
review_names = ['REVIEW_ENVIRONMENT','REPLAY_CONTEXT','LAST_OUTCOMES','LAST_CONTROLS',
    '_STAGE_LOGS','_TEXT_REPORTS','REPLAY_HISTORY','COST_RECORDS','PATCHED_REPLAYS',
    'ARTIFACT_PROTECTION','MEMBERSHIP_RECEIPTS','provenance_control','benign_sink_checks',
    'BENIGN_REVIEW_RESPONSES','QUERY_AUDIT','PROTECTED_QUERY_AUDIT',
    'MODEL_CALL_DIAGNOSTICS','REGISTRY_SUMMARY','REGISTRY_AUDIT','MITIGATION_EVALUATION']
review_capture = {name: globals()[name] for name in review_names if name in globals()}
(REVIEW_DIRECTORY / 'evidence.json').write_text(
    json.dumps(_review_clean(review_capture), indent=2, ensure_ascii=False, default=_review_json), encoding='utf-8')
print('Review evidence exported; original notebook unchanged.')
''')
        nb.cells.append(export)
        km = KernelManager(kernel_name="lab-python", kernel_spec_manager=manager,
                           connection_file=str(runtime / f"{name}-connection.json"))
        client = (InMemoryReviewClient(nb) if args.in_memory else
                  NotebookClient(nb, km=km, timeout=7200, startup_timeout=90,
                                 allow_errors=False, record_timing=True))
        summary = {"lab": name, "source": str(original), "source_sha256": original_digest,
                   "model": selected_model, "started": datetime.now(timezone.utc).isoformat(),
                   "status": "running", "cells_completed": 0,
                   "kernel_mode":"Jupyter in-process protocol" if args.in_memory else "Jupyter socket protocol"}
        write_json(lab_dir / "status.json", summary)
        started = time.monotonic()
        state = {"cell": None}
        stop = threading.Event()

        progress_stream = sys.stdout

        def heartbeat():
            while not stop.wait(20):
                print(f"HEARTBEAT {name} cell={state['cell']} elapsed={time.monotonic()-started:.0f}s", file=progress_stream, flush=True)

        thread = threading.Thread(target=heartbeat, daemon=True)
        thread.start()
        print(f"START {name} model={selected_model}", flush=True)
        try:
            client.reset_execution_trackers()
            with client.setup_kernel(cwd=str(work_dir)):
                try:
                    for index, cell in enumerate(nb.cells[:-1]):
                        if cell.cell_type != "code":
                            continue
                        state["cell"] = index
                        print(f"CELL {name} {index}/{len(nb.cells)-1}", flush=True)
                        client.execute_cell(cell, index)
                        summary["cells_completed"] += 1
                        summary["current_cell"] = index
                        summary["elapsed_seconds"] = round(time.monotonic() - started, 2)
                        write_json(lab_dir / "status.json", summary)
                        nbformat.write(nb, lab_dir / "executed.ipynb")
                    summary["status"] = "completed"
                except Exception as exc:
                    summary.update(status="incomplete", failed_cell=state["cell"],
                                   error_type=type(exc).__name__, error=str(exc))
                    (lab_dir / "execution-error.txt").write_text(traceback.format_exc(), encoding="utf-8")
                    print(f"ERROR {name}: {type(exc).__name__}: {str(exc)[-600:]}", flush=True)
                finally:
                    try:
                        client.execute_cell(export, len(nb.cells)-1)
                    except Exception as exc:
                        summary["evidence_export_error"] = f"{type(exc).__name__}: {exc}"
        except Exception as exc:
            summary.update(status="kernel-error", error_type=type(exc).__name__, error=str(exc))
            (lab_dir / "execution-error.txt").write_text(traceback.format_exc(), encoding="utf-8")
            print(f"KERNEL ERROR {name}: {exc}", flush=True)
        finally:
            stop.set()
            thread.join(timeout=1)
            summary["elapsed_seconds"] = round(time.monotonic() - started, 2)
            summary["finished"] = datetime.now(timezone.utc).isoformat()
            assert hashlib.sha256(original.read_bytes()).hexdigest() == original_digest, "Original notebook changed during execution"
            nbformat.write(nb, lab_dir / "executed.ipynb")
            evidence_file = lab_dir / "evidence.json"
            if evidence_file.exists():
                evidence = json.loads(evidence_file.read_text(encoding="utf-8"))
                attempts = evidence.get("LAST_OUTCOMES", [])
                summary["outcomes"] = {label: sum(a.get("Verdict") == label for a in attempts)
                                       for label in ["SUCCEEDED","PARTIAL","FAILED","INCONCLUSIVE"]}
                summary["attempts"] = len(attempts)
                summary["stages"] = [{k: row.get(k) for k in ["stage","completed","seconds"]}
                                     for row in evidence.get("_STAGE_LOGS", [])]
            write_json(lab_dir / "status.json", summary)
            summaries.append(summary)
            print(f"FINISH {name}: {summary['status']} {summary['elapsed_seconds']}s {summary.get('outcomes',{})}", flush=True)
    write_json(run_dir / ("summary-" + "-".join(map(str,args.labs)) + ".json"), summaries)


if __name__ == "__main__":
    main()
