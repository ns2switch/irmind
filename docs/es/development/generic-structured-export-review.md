# Decodificador estructurado genérico y vínculos de exportación

[English](../../development/generic-structured-export-review.md)

Revisión final de la identidad y los vínculos de exportación propuestos
para v0.9. El [contrato estructurado genérico](generic-structured-contract.md)
conserva las reglas de admisión aprobadas y sus vectores originales.

La identidad del decodificador es `parser-structured-generic` /
`generic-structured-source-v1`. Los formatos de fuente son `generic-json`
/ `generic-json-v1`, `generic-jsonl` / `generic-jsonl-v1` y `generic-csv`
/ `generic-csv-v1`. El catálogo existente tiene prioridad. La confianza de
esta selección de último recurso es 15. Se mantiene el rechazo de rutas de
envoltorio implícitas e inferencias temporales ambiguas. Un cambio futuro en
los registros canónicos requiere otra versión del decodificador.

## Vínculos autenticados

- `SourceManifestV2` vincula los bytes exactos, la referencia de adquisición
  y el parser seleccionado al original. `SourceRecordSetV1` vincula su digest,
  la misma fuente y el decodificador a los registros canónicos ordenados.
- El ordinal indica la posición original. El acceso comprueba el intervalo
  lógico autenticado del conjunto (posiciones aceptadas más rechazadas) y
  resuelve la tupla exacta. Una posición rechazada sigue sin fila disponible.
  Este perfil cuenta y explica cada posición de datos enmarcada que se
  rechaza. La cabecera CSV es metadato de la hoja. Si se necesita contar por
  separado una posición omitida, firmar el intervalo exige otra aprobación.
- Los offsets originales son opcionales y literales. `raw_records`, búsqueda
  y exportación citan el mismo hash y ordinal. En JSONL plano, el offset
  señala el comienzo de la línea física correspondiente. Una consulta no
  puede sustituir un valor de otra fila aunque coincidan fecha o campo.
- `MappingRunV1` registra todas las filas genéricas sin clasificar y sin
  atribuirles identidad de mapeo. Los vínculos de artefactos derivados
  existentes autentican perfil, conjunto exacto y bytes del fichero.
  Categoría y resultado siguen desconocidos. Las sugerencias proceden de
  valores autenticados y quedan fuera de los roles y del grafo confirmado.

## Vectores de exportación

El nuevo decodificador usa los compromisos de fuente y registros existentes
en caso 9 y V13. No necesita otra sección de exportación. El vector sintético
incluye un manifiesto, la trama de bytes originales y los cuerpos de conjunto
de registros. Conserva los ordinales 0 y 2 y rechaza el 1 por clave duplicada.
Las tuplas de registros y los offsets originales son reproducibles. Este
vector comprueba el vínculo de fuente. El caso firmado completo con el
Parquet del escritor real será una prueba de aceptación al implementar el
decodificador, después de aprobar su identidad.

[Vectores de los vínculos de exportación](../../development/generic-structured-export-vectors.json)
· [Generador independiente en Python](../../development/generate-generic-structured-export-vectors.py)
