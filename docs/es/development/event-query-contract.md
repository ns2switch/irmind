# Contrato de consulta estructurada · propuesta para v0.8.5

[English](../../development/event-query-contract.md)

Contrato para aprobar. `event_query` es una herramienta local de solo lectura
que consulta datos autenticados existentes. Da al modelo una alternativa a la
búsqueda de texto para eventos específicos. Conserva el punto de entrada y la
semántica de `evtx_query` para los clientes de v0.8.4. No afirma admitir campos que
necesiten un mapeo, receta firmada, decodificador o esquema de artefacto nuevo.
La propuesta conserva caso 8, V12 e identidades de fuente y artefacto en el
contrato. Añadir la herramienta al descriptor de política compartido puede
cambiar identidades compiladas de mapeo. Mide los cinco manifiestos y pide
aprobación explícita de las identidades afectadas antes de implementar.

## Admisión y argumentos

Rigen la política, el alcance del caso, las restricciones de inquilino, host y
tiempo, el presupuesto y la cancelación. Modelo y analista solo leen el índice
verificado local. El uso por subagentes requiere una vista de tarea verificada
por separado. La consulta no autoriza adquisición, consulta externa, lectura
de originales, escritura ni aprobación.

Usa argumentos escalares como los adaptadores actuales. `predicates` y `fields`
son cadenas opcionales con datos JSON cerrados. Rechaza de inicio las claves
inesperadas o duplicadas a cualquier profundidad, UTF-8 no válido, bytes de
control, números no canónicos y argumentos sobrantes.

| Argumento | Semántica propuesta |
| --- | --- |
| `from`, `to` | UTC RFC 3339 obligatorios, intervalo semiabierto `[from,to)` de hasta siete días. La precisión sigue la de la fila autenticada. |
| `source_sha256` | Hash exacto canónico de 64 hexadecimales minúsculos del inventario firmado. |
| `parser` | ID de decodificador o identificador de familia autenticado en el catálogo del caso. Se combina con `source_sha256` cuando se indican ambos. |
| `category`, `type`, `outcome` | Enumeraciones cerradas de CommonEvent. Categoría y tipo comprueban pertenencia. `unknown` es el resultado registrado y no se deduce de una proyección ausente. |
| `entity_kind`, `entity_value`, `entity_role` | Tipo y valor opcionales como par, con rol opcional. Usa la comparación y normalización de entidades tipadas existentes (incluida la IP canónica). Rechaza roles inválidos. Tipo, valor y rol deben coincidir en la misma observación. |
| `predicates` | Array de hasta cuatro objetos cerrados `{"field":"…","op":"eq|contains|range",…}`, hasta 8 KiB. Escalares de hasta 512 bytes UTF-8. `eq` y `contains` exigen solo `value`; `range` exige `min` inclusivo y `max` exclusivo. |
| `fields` | Lista ordenada de hasta ocho nombres únicos, hasta 2 KiB. Por defecto devuelve un resumen fijo de hora, categoría, tipo y resultado CommonEvent autorizados, con la cita. |
| `order`, `limit` | `asc` o `desc`, `asc` por defecto. Hasta 50 filas, 20 por defecto, sin aceptar cero. El límite de bytes puede reducir lo devuelto. |

Exige un discriminador adicional al intervalo (`source_sha256`, `parser`,
categoría, tipo, resultado, entidad o predicado de campo). Combina predicados
con AND. Valida el tipo declarado. `contains` busca texto literal y distingue
mayúsculas. `eq` compara tipos sin convertir texto en números. `range` compara
enteros con o sin signo, decimales o fechas, según el tipo declarado. Ambos
extremos deben tener ese tipo, precisión válida y `min < max`. No admite
valores especiales de coma flotante, orden local, regex, XPath, recursión,
recorrido de arrays ni SQL. Un campo ausente no coincide. Si no se puede
verificar el campo o hay ambigüedad de tipo, se indica cobertura parcial cuando
los otros predicados permiten una coincidencia. El nulo y la ausencia son
estados distintos y ninguno coincide con estos operadores.

## Autenticación, proyección y resultado

`common.<campo>` usa solo nombres registrados por CommonEvent con acceso tipado
estable. `source.<campo>` usa rutas escalares declaradas en una tabla por ID de
decodificador, versión y esquema de origen. La tabla inicial enumera rutas de
EVTX System y EventData, Linux auth y syslog, CloudTrail, Entra sign-in/audit y
flow logs. Cada entrada identifica su columna indexada o decodificada y
autenticada, el tipo de origen y los operadores. Una ruta anidada exacta tiene
hasta seis componentes ASCII de hasta 64 bytes. Resuelve una clave por nivel
sin recurrir a JSON serializado ni a otro parser. Una tabla ausente o un campo
sin soporte resta cobertura de forma explícita. Recuperarlo del original es
una operación distinta, con las reglas de adquisición ya vigentes.

Poda por parser autenticado, vínculos de fuente, alcance del caso y particiones.
Valida el inventario firmado, los bytes y la coordenada de cada fila leída en el
artefacto Parquet seleccionado. La procedencia se obtiene del vínculo de fuente
autenticado. Si el orden físico no acredita el solicitado, mantén una cola de
prioridad acotada por `(timestamp, source_sha256, record_index)`. Comprueba todos
los límites de alcance antes de observar o informar coincidencias o recuentos.

Para impedir que la consulta revele datos ocultados, compara solo valores que
el guard permite mostrar al solicitante. Un valor redactado, secreto o no
disponible cuenta como no comparable y reduce cobertura sin revelar su
coincidencia, orden ni valor en recuentos o errores. Aplica internamente el
alcance a datos autenticados. Filtra el registro de procedencia completo antes
de proyectar la vista para que la selección no quite el contexto necesario para
detectar indicios repartidos. Devuelve solo los campos visibles solicitados,
escapados dentro de `UNTRUSTED_<nonce>`. Conserva las coordenadas verificadas
fuera del filtrado. En v0.8.5 los cambios del guard requieren su propio contrato.
Mientras tanto conserva los veredictos conservadores y declara sus límites.

Devuelve intervalo, orden, fuentes y archivos verificados, filas inspeccionadas,
resultados devueltos y motivo cerrado de completitud. Motivos propuestos:
`complete`, `row_limit`, `response_limit`, `time_limit`, `scan_limit`,
`field_unavailable`, `index_incomplete`. El límite de filas indica que hay más
solo si se observó otra coincidencia. Se pueden mostrar varios motivos parciales
en orden fijo. Distingue cancelación de resultado parcial. Un fallo de hash,
esquema o coordenada es un error fijo de integridad. Afirmar una ausencia, el
primero o el último requiere búsqueda íntegra verificada, o una prueba
autenticada de que las filas no visitadas son posteriores o anteriores según
corresponda. Nunca afirma ausencia a partir de resultados parciales.

Techos propuestos: 2 s de escaneo tras admitir, 100.000 filas inspeccionadas,
128 MiB decodificados, 16 MiB de memoria de trabajo y presupuesto actual en
bytes de herramienta. Usa asignación acotada y cancela entre archivos, grupos
y filas. Al aplicar límites deja íntegra la coordenada de la fila. Documenta y
mide por separado el coste de arranque y catálogo, incluso con casos grandes
y plazos vencidos. Reutiliza recibos de herramienta, política y cancelación
existentes, sin cambiar formatos firmados.

## Aceptación sintética y publicación

El ejemplo SSH filtra una fuente Linux auth, categoría `authentication`,
`outcome=success`, una entidad de cuenta, `source.syslog.appname=sshd` y
`source.sshd.method=password`, orden ascendente. Incluye fallo anterior,
éxito con clave, éxito de otra cuenta, señuelo CloudTrail, fila en `to` y dos
filas verificadas empatadas. Los nombres de campos de los vectores son los
propuestos para la consulta. Si falta el método o servicio en la proyección
Linux autenticada actual, usa una extracción estable de bytes originales ya
indexados y autenticados, y recoge la decisión en las tablas para revisar antes
de implementar. Un cambio de mapeo requiere aprobación aparte.

Incluye muestras de EVTX 4698 y 4719, CloudTrail, Entra y flow logs, igualdad
precisa de texto, campos ausentes y duplicados, texto anidado engañoso, rango
con tipo incorrecto, predicado sobre valor ocultado, empates, recorte de
respuesta, artefactos sin autenticar, cancelación y presupuestos de consultas
repetidas. Coteja con un escaneo independiente y resuelve las citas por la
ruta indexada existente. Ejecuta los vectores EVTX vigentes sin modificar.
Guía al modelo hacia la consulta estructurada si conoce fuente, tiempo,
entidades o campos, y hacia la búsqueda textual para explorar. La validación
final hace tres repeticiones por caso privado: mediana de al menos 5/8 correctas
con citas que respaldan en el control Windows y respuesta SSH correcta y
respaldada en el control Linux.

[Vectores sintéticos](../../development/v085-evidence-query-vectors/vectors.json) · [Generador](../../development/v085-evidence-query-vectors/generate.py).
