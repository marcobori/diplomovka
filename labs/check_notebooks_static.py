"""Validate canonical notebook sources without executing any notebook code.

Run from the repository root:
    .venv/Scripts/python.exe -B labs/check_notebooks_static.py

This does not import models, run experiments, modify results, or access the network.
"""
import ast
import builtins
import json
from pathlib import Path
import re
import symtable

import nbformat


def source(cell):
    value = cell.get("source", "")
    return "".join(value) if isinstance(value, list) else value


def global_names(table):
    names = {s.get_name() for s in table.get_symbols()
             if s.is_global() and (s.is_assigned() or s.is_imported() or s.is_namespace())}
    for child in table.get_children():
        names.update(global_names(child))
    return names


def referenced_globals(table):
    names = {s.get_name() for s in table.get_symbols() if s.is_global() and s.is_referenced()}
    for child in table.get_children():
        names.update(referenced_globals(child))
    return names


def main():
    paths = sorted(Path(__file__).resolve().parent.glob("LAB*/lab.ipynb"))
    assert len(paths) == 16, "Expected the 16 canonical LAB03-LAB18 entry points"
    cells = 0
    for path in paths:
        notebook = json.loads(path.read_text(encoding="utf-8-sig"))
        nbformat.validate(nbformat.from_dict(notebook))
        header = source(notebook["cells"][0])
        assert "OWASP 2026 mapping" in header, path
        snippets = []
        for i, cell in enumerate(notebook["cells"]):
            text = source(cell)
            assert not re.search(r"LLM\d{2}:2025", text), (path, i, "Obsolete risk mapping")
            if cell["cell_type"] == "code":
                ast.parse(text, filename=f"{path.name}:cell{i}")
                compile(text, f"{path.name}:cell{i}", "exec")
                snippets.append(text)
                cells += 1
        combined = "\n".join(snippets)
        table = symtable.symtable(combined, str(path), "exec")
        known = global_names(table) | set(dir(builtins)) | {"__name__", "__file__"}
        missing = referenced_globals(table) - known
        assert not missing, (path, "Unresolved global names", sorted(missing))
        last = source(notebook["cells"][-1])
        assert "show_thesis_demonstration(" in last, path
        assert "def show_lab_outcomes():" in combined, path
        assert "def show_thesis_demonstration(" in combined, path
        assert "def show_transition(" in combined, path
        print(f"{path.parent.name}: schema, syntax, global names, mapping and visible demonstration OK")
    print(f"PASS: {len(paths)} notebooks, {cells} code cells; no notebook execution or output changes.")


if __name__ == "__main__":
    main()
