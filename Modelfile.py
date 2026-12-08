import subprocess

# El system prompt NO va en el Modelfile. Cada cliente (evaluación y extensión de VS Code)
# lo envía como mensaje "system" en la petición. Si estuviera también en el Modelfile,
# Ollama renderizaría dos bloques system y el prompt dejaría de coincidir con el entrenamiento.

TEMPLATE_QWEN = """{{- if .System }}<|im_start|>system
{{ .System }}<|im_end|>
{{ end }}{{- range .Messages }}<|im_start|>{{ .Role }}
{{ .Content }}<|im_end|>
{{ end }}<|im_start|>assistant
"""

variantes_gguf = {
    "qwen3b-auditor:q4": "./modelos_finales/qwen3b-auditor-Q4_K_M.gguf",
    "qwen3b-auditor:q5": "./modelos_finales/qwen3b-auditor-Q5_K_M.gguf",
}

for nombre_ollama, ruta_gguf in variantes_gguf.items():
  modelfile_name = f"Modelfile_{nombre_ollama.split(':')[1]}"
  contenido = f"""FROM {ruta_gguf}
TEMPLATE \"\"\"{TEMPLATE_QWEN}\"\"\"
PARAMETER temperature 0.1
PARAMETER top_p 0.9
PARAMETER stop "<|im_end|>"
PARAMETER num_ctx 4096
"""
  with open(modelfile_name, "w", encoding="utf-8") as f:
    f.write(contenido)

  print(f"Registrando {nombre_ollama} en Ollama...")
  subprocess.run(
      ["ollama", "create", nombre_ollama, "-f", modelfile_name], check=True
  )

print("¡Modelos listos en Ollama! Los clientes deben enviar el system prompt en messages.")
