"""SAST (Semgrep) sobre los mismos fragmentos. Ejecutar en Linux o WSL2: Semgrep no corre nativo en Windows."""
import json, os, re, subprocess, tempfile
from collections import defaultdict

EVAL = "eval_set.jsonl"
SALIDA = os.path.join("resultados", "semgrep.jsonl")
EXT = {"Python": "py", "JavaScript": "js"}
CWE_RE = re.compile(r"CWE-\d+", re.I)

def codigo(s):
    texto = s["messages"][1]["content"]
    bloques = re.findall(r"```[\w+-]*\n(.*?)```", texto, re.S)
    return max(bloques, key=len) if bloques else texto

def correr_semgrep(carpeta):
    p = subprocess.run(["semgrep", "--config", "p/security-audit", "--json", "--quiet", carpeta],
                       capture_output=True, text=True)
    data = json.loads(p.stdout or "{}")
    por_archivo = defaultdict(set)
    for res in data.get("results", []):
        nombre = os.path.basename(res["path"])
        for c in res.get("extra", {}).get("metadata", {}).get("cwe", []):
            m = CWE_RE.search(c)
            if m:
                por_archivo[nombre].add(m.group(0).upper())
    return por_archivo

os.makedirs("resultados", exist_ok=True)
with open(EVAL, encoding="utf-8") as f:
    muestras = [json.loads(l) for l in f]

with tempfile.TemporaryDirectory() as tmp:
    nombres = {}
    for i, s in enumerate(muestras):
        ext = EXT.get(s["meta"]["language"])
        if not ext:
            continue
        nombre = f"m{i}.{ext}"
        nombres[i] = nombre
        with open(os.path.join(tmp, nombre), "w", encoding="utf-8") as g:
            g.write(codigo(s))
    hallazgos = correr_semgrep(tmp)

with open(SALIDA, "w", encoding="utf-8") as out:
    for i in range(len(muestras)):
        if i in nombres:
            cwes = sorted(hallazgos.get(nombres[i], set()))
        else:
            cwes = None
        out.write(json.dumps({"idx": i, "cwes": cwes}, ensure_ascii=False) + "\n")
print("Listo:", SALIDA)
