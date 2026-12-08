"""Métricas por modelo y del SAST a partir de resultados/. Lee eval_set.jsonl como referencia."""
import ast, glob, json, os, re, shutil, subprocess, tempfile
from collections import Counter
from functools import lru_cache
import numpy as np
import pandas as pd
from scipy.stats import binomtest
from statsmodels.stats.proportion import proportion_confint

EVAL = "eval_set.jsonl"
CARPETA = "resultados"
CWE_RE = re.compile(r"CWE-\d+", re.I)
BLOQUE_RE = re.compile(r"```[\w+-]*\n(.*?)```", re.S)

with open(EVAL, encoding="utf-8") as f:
    EVAL_DATA = [json.loads(l) for l in f]

def cwes_de(texto):
    return [m.upper() for m in CWE_RE.findall(texto)]

def ultimo_bloque(texto):
    b = BLOQUE_RE.findall(texto)
    return b[-1] if b else None

def valido(lang, codigo):
    """True/False si se puede verificar; None si no hay verificador disponible."""
    if not codigo:
        return False
    if lang == "Python":
        try:
            ast.parse(codigo)
            return True
        except SyntaxError:
            return False
    if lang == "JavaScript":
        if not shutil.which("node"):
            return None
        ext = ".mjs" if re.search(r"^\s*(import|export)\s", codigo, re.M) else ".js"
        with tempfile.NamedTemporaryFile("w", suffix=ext, delete=False, encoding="utf-8") as t:
            t.write(codigo)
            ruta = t.name
        try:
            p = subprocess.run(["node", "--check", ruta], capture_output=True, timeout=20)
            return p.returncode == 0
        finally:
            os.remove(ruta)
    return None

@lru_cache(maxsize=None)
def valido_referencia(idx):
    m = EVAL_DATA[idx]["meta"]
    return valido(m["language"], m["fixed_code"])

def cargar_detalle(archivo):
    ultimo, errores = {}, 0
    with open(archivo, encoding="utf-8") as f:
        for r in map(json.loads, f):
            if r["error"]:
                errores += 1
                continue
            ultimo[r["idx"]] = r
    return [ultimo[i] for i in sorted(ultimo)], errores

def cargar_sast():
    ruta = os.path.join(CARPETA, "semgrep.jsonl")
    if not os.path.exists(ruta):
        return None
    with open(ruta, encoding="utf-8") as f:
        return {r["idx"]: set(r["cwes"]) for r in map(json.loads, f) if r["cwes"] is not None}

def ic(k, n):
    if n == 0:
        return "n/a"
    lo, hi = proportion_confint(k, n, method="wilson")
    return f"{100*k/n:.1f} [{100*lo:.1f}–{100*hi:.1f}]"

def pct(k, n):
    return round(100 * k / n, 2) if n else None

def evaluar(nombre, regs, errores, sast):
    vul = [r for r in regs if r["tipo"] == "vulnerable"]
    par = [r for r in regs if r["tipo"] == "parche"]
    hit, cont, alarma = {}, {}, {}
    for r in vul:
        cw = cwes_de(r["respuesta"])
        real = r["real"].upper()
        hit[r["idx"]] = (cw[0] if cw else "NINGUNO") == real
        cont[r["idx"]] = real in cw
    for r in par:
        alarma[r["idx"]] = len(cwes_de(r["respuesta"])) > 0

    nv, npar = len(hit), len(alarma)
    k_sens, k_fa = sum(hit.values()), sum(alarma.values())
    sens = k_sens / nv if nv else 0.0
    far = k_fa / npar if npar else 0.0

    val = [valido(EVAL_DATA[r["idx"]]["meta"]["language"], ultimo_bloque(r["respuesta"])) for r in vul]
    val = [v for v in val if v is not None]
    ref = [valido_referencia(r["idx"]) for r in vul]
    ref = [v for v in ref if v is not None]
    seg = [r["seg"] for r in regs]
    tps = [r["tps"] for r in regs if r["tps"]]

    fila = {
        "Modelo": nombre, "Vulnerables": nv, "Parches": npar, "Errores": errores,
        "Sensibilidad IC95 %": ic(k_sens, nv),
        "Contiene CWE real %": pct(sum(cont.values()), nv),
        "Falsas alarmas IC95 %": ic(k_fa, npar),
        "Balanced acc %": round(100 * (sens + (1 - far)) / 2, 2),
        "Parche válido %": pct(sum(val), len(val)),
        "Referencia válida %": pct(sum(ref), len(ref)),
        "Seg mediana": round(float(np.median(seg)), 2) if seg else None,
        "Tokens/s mediana": round(float(np.median(tps)), 1) if tps else None,
    }
    if sast is not None:
        # Híbrido aproximado: se alerta solo si Semgrep Y el LLM coinciden
        h_sens = [hit[i] and (EVAL_DATA[i]["meta"]["cwe_id"].upper() in sast.get(i, set())) for i in hit]
        h_fa = [alarma[j] and len(sast.get(j, set())) > 0 for j in alarma]
        fila["Híbrido sensibilidad IC95 %"] = ic(sum(h_sens), len(h_sens))
        fila["Híbrido falsas alarmas IC95 %"] = ic(sum(h_fa), len(h_fa))
    return fila, hit, alarma

def fila_sast(sast):
    vul = [i for i, m in enumerate(EVAL_DATA) if m["meta"]["tipo"] == "vulnerable" and i in sast]
    par = [i for i, m in enumerate(EVAL_DATA) if m["meta"]["tipo"] == "parche" and i in sast]
    k_s = sum(EVAL_DATA[i]["meta"]["cwe_id"].upper() in sast[i] for i in vul)
    k_f = sum(len(sast[i]) > 0 for i in par)
    return {"Modelo": "Semgrep solo (SAST)", "Vulnerables": len(vul), "Parches": len(par), "Errores": 0,
            "Sensibilidad IC95 %": ic(k_s, len(vul)),
            "Contiene CWE real %": pct(k_s, len(vul)),
            "Falsas alarmas IC95 %": ic(k_f, len(par)),
            "Balanced acc %": round(100 * ((k_s / max(len(vul), 1)) + (1 - k_f / max(len(par), 1))) / 2, 2)}

def mcnemar(A, B):
    comunes = set(A) & set(B)
    a = sum(A[k] and not B[k] for k in comunes)
    b = sum(B[k] and not A[k] for k in comunes)
    p = binomtest(a, a + b, 0.5).pvalue if a + b else 1.0
    return {"pares": len(comunes), "solo A": a, "solo B": b, "p": round(p, 4)}

def main():
    sast = cargar_sast()
    filas, modelos = [], {}
    for archivo in sorted(glob.glob(os.path.join(CARPETA, "detalle_*.jsonl"))):
        regs, errores = cargar_detalle(archivo)
        if not regs:
            continue
        nombre = regs[0]["modelo"]
        fila, hit, alarma = evaluar(nombre, regs, errores, sast)
        filas.append(fila)
        modelos[nombre] = (hit, alarma, regs)
    if sast is not None:
        filas.insert(0, fila_sast(sast))

    df = pd.DataFrame(filas)
    print(df.to_string(index=False))
    df.to_csv(os.path.join(CARPETA, "resumen.csv"), index=False)

    etiquetas = [m["meta"]["cwe_id"] for m in EVAL_DATA if m["meta"]["tipo"] == "vulnerable"]
    top, k = Counter(etiquetas).most_common(1)[0]
    print(f"\nBaseline mayoritaria ({top}): {100*k/len(etiquetas):.1f}% sobre {len(etiquetas)} vulnerables")

    for nombre, (hit, alarma, regs) in modelos.items():
        pred = Counter((cwes_de(r["respuesta"]) or ["NINGUNO"])[0]
                       for r in regs if r["tipo"] == "vulnerable")
        print(f"\nCWE predichos (primer CWE) por {nombre}:", pred.most_common(5))

    nombres = list(modelos)
    for i in range(len(nombres)):
        for j in range(i + 1, len(nombres)):
            A, B = modelos[nombres[i]][0], modelos[nombres[j]][0]
            print(f"\nMcNemar (acierto CWE) {nombres[i]} vs {nombres[j]}:", mcnemar(A, B))

if __name__ == "__main__":
    main()
