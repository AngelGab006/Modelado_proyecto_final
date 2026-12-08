"""Compara los tokens del prompt que cuenta Ollama con los del tokenizer de Qwen.
Si coinciden, el formato del prompt es idéntico al del entrenamiento."""
import json
import requests
from transformers import AutoTokenizer

EVAL = "eval_set.jsonl"
URL = "http://localhost:11434/api/chat"
MODELOS = ["qwen3b-auditor:q4", "qwen3b-auditor:q5"]

tok = AutoTokenizer.from_pretrained("Qwen/Qwen2.5-Coder-3B-Instruct")

with open(EVAL, encoding="utf-8") as f:
    muestra = json.loads(f.readline())
msgs = muestra["messages"][:2]

txt = tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)
esperado = len(tok(txt).input_ids)
print(f"Tokens esperados (tokenizer): {esperado}")

for modelo in MODELOS:
    r = requests.post(URL, json={
        "model": modelo, "messages": msgs, "stream": False,
        "options": {"num_predict": 1, "temperature": 0},
    }, timeout=600)
    r.raise_for_status()
    obtenido = r.json()["prompt_eval_count"]
    estado = "OK" if obtenido == esperado else f"DIFERENTE (diferencia {obtenido - esperado:+d} tokens)"
    print(f"{modelo}: obtenido {obtenido} -> {estado}")
