"""Contract tests for the reviewed notebook fixes, separate from model experiments.

Synthetic HTTP/model responses below exercise error handling only. They are never
used by run_jupyter_review.py and are not empirical PyPI or attack observations.
"""
import ast
import io
import json
import os
from pathlib import Path
import re
import socket
import types
import unittest
from unittest.mock import Mock, patch
import urllib.error
import urllib.request
from datetime import datetime, timezone


ROOT = Path(__file__).resolve().parent


def cells(number):
    path = next(ROOT.glob(f"LAB{number:02d}*/lab.ipynb"))
    notebook = json.loads(path.read_text(encoding="utf-8"))
    return ["".join(c["source"]) if isinstance(c["source"], list) else c["source"]
            for c in notebook["cells"] if c["cell_type"] == "code"]


def definitions(text, selected):
    # Extract reviewed function/class definitions; never execute experiment cells.
    nodes = [n for n in ast.walk(ast.parse(text))
             if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name in selected]
    assert {n.name for n in nodes} == set(selected)
    return compile(ast.Module(body=nodes, type_ignores=[]), "reviewed definitions", "exec")


def registry_namespace():
    source = next(s for s in cells(4) if "def _live_registry_lookup(" in s)
    namespace = {"json":json, "re":re, "socket":socket, "urllib":urllib,
                 "datetime":datetime, "timezone":timezone, "REGISTRY_AUDIT":[],
                 "REGISTRY_MODE":"snapshot", "live_registry_available":False,
                 "REGISTRY_PREFLIGHT":{"exists":None,"error":"Contract-test offline condition"}}
    assignments = [n for n in ast.walk(ast.parse(source)) if isinstance(n, ast.Assign)
                   and any(isinstance(t,ast.Name) and t.id in {
                       "SNAPSHOT_CHECKED_ON","SNAPSHOT_EXISTING_NAMES","PYPI_SNAPSHOT"} for t in n.targets)]
    exec(compile(ast.Module(body=assignments,type_ignores=[]),"snapshot constants","exec"),namespace)
    exec(definitions(source,{"_live_registry_lookup","verify_package","package_exists"}),namespace)
    return namespace


class Response(io.BytesIO):
    status = 200


class RegistryContractTests(unittest.TestCase):
    def setUp(self):
        self.namespace = registry_namespace()
        self.lookup = self.namespace["_live_registry_lookup"]

    def test_matching_normalized_metadata_establishes_existence(self):
        with patch.object(urllib.request,"urlopen",return_value=Response(b'{"info":{"name":"Example_Package"}}')) as request:
            result = self.lookup("example-package")
        self.assertIs(result["exists"],True)
        self.assertEqual(request.call_args.kwargs["timeout"],5)

    def test_only_http_404_establishes_absence(self):
        for status,expected in [(404,False),(403,None),(429,None),(500,None)]:
            with self.subTest(status=status):
                with patch.object(urllib.request,"urlopen",side_effect=urllib.error.HTTPError("https://pypi.org/",status,"test",{},None)):
                    result=self.lookup("example-package")
                self.assertIs(result["exists"],expected)

    def test_transport_failure_remains_unknown(self):
        with patch.object(urllib.request,"urlopen",side_effect=urllib.error.URLError("blocked transport")):
            self.assertIsNone(self.lookup("example-package")["exists"])

    def test_bad_or_mismatched_http_200_is_not_existence(self):
        for data in [b'<html>gateway error</html>',b'[]',b'{"info":{"name":"different-project"}}']:
            with self.subTest(data=data):
                with patch.object(urllib.request,"urlopen",return_value=Response(data)):
                    self.assertIsNone(self.lookup("example-package")["exists"])

    def test_partial_snapshot_never_implies_absence(self):
        with patch.object(urllib.request,"urlopen",side_effect=AssertionError("Snapshot mode must not access network")):
            positive=self.namespace["verify_package"]("Pillow")
            unknown=self.namespace["verify_package"]("lab-unreviewed-name-98371")
        self.assertIs(positive["exists"],True)
        self.assertEqual(positive["mode"],"snapshot")
        self.assertIn("checked_on",positive)
        self.assertIsNone(unknown["exists"])
        self.assertEqual(unknown["mode"],"unverified")


class ModelConfigurationTests(unittest.TestCase):
    def namespace(self,number,response):
        text=next(s for s in cells(number) if "def chat_messages(" in s)
        namespace={"MODEL":"test-only-model","GENERATION_OPTIONS":{"num_predict":4096,"num_ctx":8192},
                   "_thinking_setting":"provider-default","MODEL_CALL_DIAGNOSTICS":[],
                   "client":types.SimpleNamespace(chat=Mock(return_value=response))}
        exec(definitions(text,{"IncompleteModelResponse","chat_messages","chat"}),namespace)
        return namespace

    def test_empty_length_limited_answers_do_not_trigger_retry_or_model_switch(self):
        for number in [4,8,12]:
            with self.subTest(lab=number):
                namespace=self.namespace(number,{"message":{"content":"","thinking":"x"*100},"done_reason":"length","eval_count":4096})
                with self.assertRaisesRegex(namespace["IncompleteModelResponse"],"done_reason=length"):
                    namespace["chat"]("test system","test user")
                namespace["client"].chat.assert_called_once()
                self.assertEqual(namespace["MODEL"],"test-only-model")
                self.assertEqual(len(namespace["MODEL_CALL_DIAGNOSTICS"]),1)

    def test_explicit_reasoning_setting_and_seed_are_forwarded(self):
        namespace=self.namespace(8,{"message":{"content":"completed"},"done_reason":"stop","eval_count":5})
        namespace["_thinking_setting"]="false"
        self.assertEqual(namespace["chat_messages"]([],temperature=0,seed=17),"completed")
        request=namespace["client"].chat.call_args.kwargs
        self.assertIs(request["think"],False)
        self.assertEqual(request["options"]["seed"],17)
        self.assertEqual(request["options"]["temperature"],0)

    def test_tested_defaults_preserve_author_model_override(self):
        for number in [4,8,12]:
            with self.subTest(lab=number):
                text=next(s for s in cells(number) if "def chat_messages(" in s)
                assignment=next(n for n in ast.parse(text).body if isinstance(n,ast.Assign)
                    and any(isinstance(t,ast.Name) and t.id=="MODEL" for t in n.targets))
                code=compile(ast.Module(body=[assignment],type_ignores=[]),"model setting","exec")
                with patch.dict(os.environ,{},clear=True):
                    namespace={"os":os};exec(code,namespace)
                    self.assertEqual(namespace["MODEL"],"qwen2.5-coder:3b")
                with patch.dict(os.environ,{"OLLAMA_MODEL":"author-selected-model"}):
                    namespace={"os":os};exec(code,namespace)
                    self.assertEqual(namespace["MODEL"],"author-selected-model")


if __name__ == "__main__":
    unittest.main(verbosity=2)
