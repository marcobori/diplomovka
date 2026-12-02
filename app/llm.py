"""Bounded local Ollama access shared by the thesis labs. No models are downloaded."""
import os
from urllib.parse import urlparse
import ollama

# MODEL = os.environ.get("OLLAMA_MODEL", "gemma4:12b")
MODEL = os.environ.get("OLLAMA_MODEL", "llama3.1:8b-instruct-q4_K_M")
_HOST = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434")
if urlparse(_HOST).hostname not in {"localhost", "127.0.0.1", "::1"}:
    raise ValueError("Thesis labs require a local Ollama host.")
client = ollama.Client(host=_HOST, timeout=120.0)

def chat(system_prompt: str, user_prompt: str, temperature: float = 0.2,
         seed: int = 42) -> str:
    response = client.chat(
        model=MODEL,
        messages=[{"role":"system", "content":system_prompt},
                  {"role":"user", "content":user_prompt}],
        options={"temperature":temperature, "seed":seed,
                 "num_predict":10000, "num_ctx":8192},
    )
    content = response["message"]["content"]
    if not content or not content.strip():
        raise RuntimeError("Ollama produced no final answer; mark this trial incomplete, not attack failure.")
    return content
