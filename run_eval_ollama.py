"""Evalúa modelos servidos por Ollama sobre eval_set.jsonl. Retoma si se interrumpe."""
import json, os, re, time
import requests

URL = "http://localhost:11434/api/chat"
EVAL = "eval_set.jsonl"
CARPETA = "resultados"
MODELOS = {
    "1. GGUF Q4_K_M (fine-tuned)": "qwen3b-auditor:q4",
    "2. GGUF Q5_K_M (fine-tuned)": "qwen3b-auditor:q5",
    "B. Base qwen2.5-coder 3B Q4_K_M": "qwen2.5-coder:3b",
}
# Parámetros de producción según el documento (Modelfile); num_predict subido para no cortar parches
OPCIONES = {"temperature": 0.1, "top_p": 0.9, "num_ctx": 4096, "num_predict": 512, "seed": 42}

def slug(nombre):
    return re.sub(r"\W+", "_", nombre).strip("_")

def responder(modelo, mensajes):
    r = requests.post(URL, json={"model": modelo, "messages": mensajes,
                                 "stream": False, "options": OPCIONES}, timeout=600)
    r.raise_for_status()
    d = r.json()
    dur = d.get("eval_duration", 0) / 1e9
    tps = d.get("eval_count", 0) / dur if dur else 0.0
    return d["message"]["content"], tps

def correr(nombre, modelo):
    os.makedirs(CARPETA, exist_ok=True)
    archivo = os.path.join(CARPETA, f"detalle_{slug(nombre)}.jsonl")
    with open(EVAL, encoding="utf-8") as f:
        muestras = [json.loads(l) for l in f]
    hechos = set()
    if os.path.exists(archivo):
        with open(archivo, encoding="utf-8") as f:
            hechos = {r["idx"] for r in map(json.loads, f) if not r["error"]}
    pendientes = [i for i in range(len(muestras)) if i not in hechos]
    print(f"{nombre}: {len(hechos)} hechos, {len(pendientes)} pendientes", flush=True)
    with open(archivo, "a", encoding="utf-8") as f:
        for i in pendientes:
            m = muestras[i]
            t0 = time.time()
            error, texto, tps = None, "", 0.0
            try:
                texto, tps = responder(modelo, m["messages"])
            except Exception as e:
                error = f"{type(e).__name__}: {str(e)[:200]}"
            reg = {"modelo": nombre, "idx": i, "tipo": m["meta"]["tipo"], "par": m["meta"]["par"],
                   "real": m["meta"]["cwe_id"], "respuesta": texto,
                   "seg": round(time.time() - t0, 2), "tps": round(tps, 1), "error": error}
            f.write(json.dumps(reg, ensure_ascii=False) + "\n")
            f.flush()
            print(i, reg["seg"], "ERROR" if error else "", flush=True)
    print("listo:", nombre, flush=True)

if __name__ == "__main__":
    for nombre, modelo in MODELOS.items():
        correr(nombre, modelo)
