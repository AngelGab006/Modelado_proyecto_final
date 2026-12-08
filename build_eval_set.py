"""Construye eval_set.jsonl: pares (vulnerable, parche) de CWE concretos, muestreo aleatorio reproducible."""
import json, random, re
from transformers import AutoTokenizer

TEST = "cvefixes_test.jsonl"
SALIDA = "eval_set.jsonl"
N_PARES = 80
SEMILLA = 42
MAX_PROMPT_TOKENS = 3500
ETIQ_PARCHE = "SIN_VULNERABILIDAD"

tok = AutoTokenizer.from_pretrained("Qwen/Qwen2.5-Coder-3B-Instruct")

def n_tokens(msgs):
    txt = tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)
    return len(tok(txt).input_ids)

def prompt_ok(msgs):
    largo = len(msgs[0]["content"]) + len(msgs[1]["content"])
    return largo <= 40_000 and n_tokens(msgs) <= MAX_PROMPT_TOKENS

def prompt_parche(s):
    """Mismo formato de usuario que en entrenamiento, con el código ya parcheado."""
    lang = s["meta"]["language"]
    user = (f"Analiza el siguiente código en {lang} e identifica posibles brechas de ciberseguridad:"
            f"\n\n```{lang.lower()}\n{s['meta']['fixed_code']}\n```")
    return [s["messages"][0], {"role": "user", "content": user}]

pool = []
with open(TEST, encoding="utf-8") as f:
    for i, linea in enumerate(f):
        s = json.loads(linea)
        if not re.fullmatch(r"CWE-\d+", s["meta"]["cwe_id"]):  # excluye NVD-CWE-noinfo / Other
            continue
        vul = s["messages"][:2]
        par = prompt_parche(s)
        if prompt_ok(vul) and prompt_ok(par):
            pool.append((i, s, par))

elegidos = random.Random(SEMILLA).sample(pool, min(N_PARES, len(pool)))

with open(SALIDA, "w", encoding="utf-8") as f:
    for orig, s, par in elegidos:
        base = {"language": s["meta"]["language"], "par": orig}
        reg_v = {"messages": s["messages"][:2],
                 "meta": {**base, "cwe_id": s["meta"]["cwe_id"], "tipo": "vulnerable",
                          "fixed_code": s["meta"]["fixed_code"]}}
        reg_p = {"messages": par, "meta": {**base, "cwe_id": ETIQ_PARCHE, "tipo": "parche"}}
        f.write(json.dumps(reg_v, ensure_ascii=False) + "\n")
        f.write(json.dumps(reg_p, ensure_ascii=False) + "\n")

print(f"Pool utilizable: {len(pool)} | pares escritos: {len(elegidos)} | consultas por modelo: {2*len(elegidos)}")
