# Lotes firmados de adquisición e indexación

[English](../../development/batch-acquisition-contract.md)

Propuesta para v0.9 con marcador de caso y revisión de exportación nuevos
(candidatos caso 9 y exportación V13). El sobre exterior exacto y los códigos
de auditoría requieren otra revisión de vectores antes de implementar.

## Adquisición

Inventaría todo el árbol seleccionado mediante un recorrido acotado que
no sigue enlaces. Representa las rutas inválidas y los ficheros inestables o
ilegibles con motivos explícitos. Para cada fichero legible, hashea los
bytes exactos desde el descriptor regular abierto, acota el tamaño y el
trabajo simultáneo y vuelve a comprobar identidad y estabilidad.
El hash y la validación de ruta preceden a la indexación. Un cambio durante
el hash queda registrado y requiere otro intento de adquisición. Una
cancelación deja la adquisición explícitamente incompleta. El cierre
firmado compromete los recuentos exactos de rutas, bytes, resultados y
lotes. Sellar una adquisición incompleta requiere definir y aprobar esa
transición y sus limitaciones de evidencia.

Cada lote es una tabla canónica ordenada de ruta relativa, tamaño observado,
SHA-256 y resultado. Aplica las reglas vigentes para rutas relativas UTF-8
seguras y ordena por bytes UTF-8. Rechaza duplicados en la adquisición y
lotes cuyo primer ordinal no corresponda al comprometido. Los vectores
provisionales usan un máximo de 1.024 fichas por lote. Codifica longitudes de
texto como u32 big-endian, tamaños como u64 big-endian y resultado como un
byte. Para una adquisición fallida usa indicadores de presencia de tamaño y
hash y un motivo fijo. Un acompañante legible conserva tamaño y hash.

La cabecera firmada del lote compromete ID del caso y de adquisición,
ordinal del lote, primer ordinal de fichero, recuento y raíz Merkle.
Separa dominios de hoja, nodo binario, nodo impar y cabecera de raíz. La
hoja compromete el ordinal del fichero y su codificación. El cierre
compromete la secuencia ordenada de identidades de lote y los totales.
La cadena del caso autentica ambas cabeceras. El verificador deriva la forma
del árbol del recuento, comprueba el ordinal y rechaza hermanos de más o de
menos aunque una prueba presentada llegue a una raíz.

Guarda la tabla y la cabecera firmada en una sola transacción SQLite
duradera de la base del caso. Cada lote normal lleva una firma de Analyst
y una barrera de confirmación. El número de llamadas fsync depende del
checkpoint de SQLite y del sistema de ficheros. Conserva la persistencia
de los Parquet publicados aparte. Una transacción interrumpida o de
resultado incierto no se anuncia como adquirida hasta confirmar su recibo
firmado completo.

## Indexación

Indexa los lotes verificados en segundo plano. Reabre cada original bajo
la raíz autorizada y coteja hash y tamaño antes de aceptar proyecciones.
Reanuda a partir de resultados firmados del mismo fichero y perfil de
decodificador o mapeo. Distingue rechazo, fuente vacía, original cambiado y
proyección correcta. Un lote firmado de indexación incluye un resultado
por fichero y, cuando corresponda, recuento de filas e identidades de
conjunto de registros y Parquet. Conserva las validaciones de publicación y
citas exactas. La prioridad solo cambia el orden. Cada fichero adquirido
sigue en cola hasta que exista un resultado.

El analista puede consultar las filas que ya están indexadas. La interfaz,
los metadatos de herramientas del modelo y los informes incluyen recuentos
y bytes adquiridos, indexados, pendientes y fallidos. Una consulta parcial
puede citar filas presentes. Los recuentos exactos o afirmaciones de
ausencia requieren cobertura completa de lo pertinente. El sellado exige
indexación completa o firma las listas exactas pendientes y fallidas como
limitación, sujeto a aprobación de esa transición.

## Verificación y exportación

Exporta las tablas canónicas de lote, cabeceras firmadas y compromiso de
inventario ordenado en una sección propia. La verificación completa coteja
cada ficha, raíces, rutas, relaciones de resultados, cobertura y hashes de
artefactos. Una prueba individual lleva cabecera firmada, hoja, hermanos
ordenados y cabecera de adquisición con sus firmas. Si se aportan los
originales, compara sus hashes y tamaños. Una prueba válida demuestra
pertenencia del fichero correspondiente. Una exportación sin originales
comprueba los compromisos y derivados incluidos e identifica los originales
que hay que aportar aparte.

El marcador propuesto excluye casos anteriores conforme a la política
pre-1.0. Este diseño no cambia el caso ni la exportación de v0.8.3.

[Vectores provisionales de hojas y Merkle](../../development/batch-acquisition-vectors.json)
