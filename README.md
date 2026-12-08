# Modelado: fine-tuning de Qwen2.5-Coder-3B para auditoría de código

Entrenamiento y evaluación del modelo `qwen3b-auditor`, un fine-tuning supervisado con LoRA sobre
Qwen2.5-Coder-3B-Instruct para clasificar vulnerabilidades (CWE), explicarlas y proponer un parche, en
Python y JavaScript. Usa los datos de CVEfixes.

El modelo final se sirve con Ollama y lo consume el repositorio **auditor**.

> **Lee primero los resultados y limitaciones.** La evaluación es pequeña (80 pares) y tiene
> limitaciones metodológicas documentadas abajo. No es una medición de generalización.

## Contenido

| Archivo | Para qué sirve |
|---|---|
| `Modelado.ipynb` | Descarga `hitoshura25/cvefixes` desde Hugging Face, genera `cvefixes_train.jsonl` y `cvefixes_test.jsonl`, y entrena con LoRA sobre todos los módulos lineales de atención y MLP. Pensado para Google Colab con GPU T4. |
| `Empaquetar_modelos.ipynb` | Fusiona el adaptador LoRA con la base y exporta las variantes GGUF `Q4_K_M` y `Q5_K_M`. Las celdas de AWQ no se usaron en la evaluación final. |
| `Modelfile.py` | Registra `qwen3b-auditor:q4` y `:q5` en Ollama, con plantilla ChatML y parámetros de inferencia. El system prompt no va en el Modelfile. |
| `build_eval_set.py` | Construye `eval_set.jsonl`: 80 pares (vulnerable, parche) muestreados con semilla 42. |
| `verificar_plantilla.py` | Comprueba que el prompt que recibe Ollama tenga los mismos tokens que el del entrenamiento. |
| `run_eval_ollama.py` | Evalúa los modelos vía Ollama sobre `eval_set.jsonl`. Se puede interrumpir y reanudar. |
| `semgrep_baseline.py` | Ejecuta Semgrep sobre los mismos fragmentos como referencia. Requiere Linux o WSL2. |
| `metricas.py` | Calcula sensibilidad, falsas alarmas, balanced accuracy, validez de parches, McNemar y distribución de CWE predichos. |
| `historico/` | Notebook de la primera evaluación en Colab. Sus métricas están superadas: se usaba una muestra distinta (primeros 100 casos con etiquetas NVD) y F1 ponderado. Úsalo solo como historial. |

Los datos (`cvefixes_*.jsonl`), los checkpoints, los GGUF y los resultados **no están en el repositorio**:
se generan al ejecutar los notebooks y scripts, y pesan demasiado para Git.

## Replicar el experimento

### 1. Entrenamiento (Google Colab, GPU T4)

Ejecuta `Modelado.ipynb` de principio a fin. Descarga `hitoshura25/cvefixes` desde Hugging Face y genera
`cvefixes_train.jsonl` y `cvefixes_test.jsonl`. Descarga esos dos archivos a la raíz de este repositorio local
para usarlos en la evaluación.

Después ejecuta `Empaquetar_modelos.ipynb`. Debe dejar en `modelos_finales/` los archivos:

- `qwen3b-auditor-Q4_K_M.gguf`
- `qwen3b-auditor-Q5_K_M.gguf`

### 2. Evaluación (equipo local con Ollama)

Requisitos: Ollama en ejecución, Python 3.10+, `pip install -r requirements.txt`. Los pasos van en este orden,
desde la raíz del repositorio:

```
ollama pull qwen2.5-coder:3b
python Modelfile.py
python build_eval_set.py
python verificar_plantilla.py
python run_eval_ollama.py
python semgrep_baseline.py
python metricas.py
```

- `ollama pull qwen2.5-coder:3b` descarga el modelo base, que se compara con el fine-tuned con la misma
  cuantización Q4_K_M.
- `build_eval_set.py` necesita `cvefixes_test.jsonl`. Usa la semilla 42, así que obtienes los mismos 80
  pares.
- `verificar_plantilla.py` necesita `eval_set.jsonl`, así que va después de `build_eval_set.py`. Debe
  imprimir `OK` para ambos modelos antes de evaluar.
- `run_eval_ollama.py` tarda varias horas en una GPU de 6 GB. Guarda avances en `resultados/`.
- `semgrep_baseline.py` se ejecuta en Linux o WSL2.
- `metricas.py` imprime la tabla y guarda `resultados/resumen.csv`.

Si cambias `eval_set.jsonl`, borra `resultados/` antes de volver a evaluar.

## Resultados

Los resultados y su interpretación están en el documento del proyecto. Este repositorio permite
reproducirlos, no reemplaza esa discusión.

## Limitaciones metodológicas

Están documentadas en el documento del proyecto y se resumen aquí para quien replique:

- **Selección del checkpoint sobre el conjunto de prueba.** Durante el entrenamiento, `cvefixes_test.jsonl`
  se usó como `eval_dataset`, y se eligió `checkpoint-300` con su pérdida. Las cifras del modelo fine-tuned
  son optimistas.
- **División por fila, no por commit ni repositorio.** Hay código idéntico en train y test: 31 de 312
  filas de prueba (10%), y 12 de los 80 vulnerables de la evaluación (15%). `metricas.py` no separa estos
  casos; la comparación por subconjuntos se hizo aparte.
- **Solo código vulnerable en el entrenamiento.** Por eso el modelo alerta sobre casi todo el código
  parcheado. Las falsas alarmas del fine-tuned son altas, y el repositorio no las corrige.
- **Entrenamiento truncado a 1024 tokens.** Los ejemplos más largos pueden perder la respuesta con el CWE.
- **Evaluación pequeña.** 80 vulnerables y 80 parches dan intervalos de confianza amplios.
- **Adivinar siempre CWE-79 acierta el 26%** en esta muestra. Compara siempre contra esa línea base.
- **Validación sintáctica solo como filtro.** `ast.parse` y `node --check` no comprueban que el parche
  corrija la vulnerabilidad.

## Dependencias de entorno

- Python 3.10+ para los scripts locales.
- Google Colab con GPU T4 para los notebooks de entrenamiento y empaquetado.
- Ollama para la evaluación y el servicio del modelo.
