# Propuesta de consulta estructurada de EVTX

[English](../../development/evtx-query-contract.md)

Estado. Contrato para revisar. Propongo v0.8.4 para permitir que v0.8.3 publique
sus correcciones aprobadas por separado. La consulta no requiere nuevos
formatos firmados, dependencias, mapeos ni índices de ingesta. Si una proyección
no puede leer un campo con esos contratos, se pide revisión aparte.

## Herramienta y política

`evtx_query` es una herramienta local de solo lectura. Lee los campos indexados
originales verificados de fuentes cuyo parser firmado es `parser-evtx`.
No abre rutas, cambia el alcance del caso ni ejecuta XPath, expresiones
regulares, XML o instrucciones de un valor. Aplica la autorización local,
presupuesto de herramientas, cancelación y límites de caso y organización.
La primera versión se ofrece al analista y al modelo principal. Para ofrecerla
a subagentes hace falta integrar la vista verificada de la tarea.

Se usan argumentos escalares admitidos por el protocolo actual.

| Argumento | Contrato |
|---|---|
| `from`, `to` | Marcas UTC RFC 3339 obligatorias por pares. Intervalo semiabierto `[from,to)`, máximo siete días. |
| `channel`, `provider` | Textos exactos opcionales, de 1–256 bytes UTF-8 cada uno. El proveedor es el nombre autenticado de System Provider. |
| `event_id` | ID decimal sin signo de 0 a 65535. Compara un entero JSON o texto decimal canónico en la proyección EVTX. Lee solo el escalar o `#text`. |
| `system_field`, `system_op`, `system_value` | Terna opcional completa con `eq` o `contains`. Campos cerrados `Computer`, `EventRecordID`, `Level`, `Task`, `Opcode`, `Keywords`, `UserID`. Campos numéricos tipados comparan enteros decimales sin signo ni exponente y solo admiten `eq`. Los demás comparan texto escalar. |
| `data_field`, `data_op`, `data_value` | Terna opcional completa. Nombre exacto del campo EventData, de 1–128 bytes, y valor de 1–512 bytes. `eq` o `contains` literal sensible a mayúsculas. |
| `order`, `limit` | `asc` por defecto o `desc`. Límite de 1–50 filas, 20 por defecto. |

Se exige al menos canal, proveedor o ID. Combina los predicados con AND.
Los valores ausentes, nulos, de otro tipo o ambiguos no coinciden. Nombres
EventData duplicados, arrays de procedencia ambigua y formas desconocidas
cuentan como campo no disponible. Nunca serializa objetos para buscar
coincidencias ni acepta valores de tipo distinto. Valida nombres y valores
antes de ejecutar. Rechaza controles, rutas arbitrarias, argumentos
desconocidos y ternas incompletas. Conserva las convenciones de nombres y
`#text` de los eventos parseados, sin búsqueda recursiva. `TaskContent`
es texto opaco. La herramienta puede devolverlo sin ejecutar ni expandir
el XML.

La descripción para el modelo indica cuándo usarla. Se prefiere si canal,
proveedor, ID, campo conocido o ventana precisa acotan la pregunta. La
búsqueda de texto sigue disponible para explorar sin esos discriminadores.
Una afirmación de ausencia requiere cobertura completa.

## Límites y resultados

Acota por fuente autenticada, tiempo y filtros de caso y consulta campos
de los bytes indexados y verificados. Techos propuestos por petición de
100.000 filas examinadas, 128 MiB de filas decodificadas, 2 segundos y 16 MiB
de memoria de trabajo. Comprueba cancelación entre grupos de filas y entre
filas. Si no está disponible el orden temporal verificado, retén las mejores
coincidencias con memoria acotada. Ordena por
`(timestamp, source_sha256, record_index)` en el sentido pedido. Una
exploración parcial no acredita un orden global completo.

Muestra intervalo, ficheros, filas examinadas, filas devueltas y completitud
explícita. Distingue lectura completa, truncamiento por límite de filas y
lectura parcial por escaneo, tiempo, datos verificados no disponibles o
límite de respuesta. Una respuesta parcial permite citar lo devuelto. No
acredita ausencia. Una fila cuya integridad no se pueda verificar provoca
error y no se omite en silencio para afirmar completitud.

Cada fila incluye hora UTC, canal, proveedor, ID, campos pertinentes,
`source_sha256` e índice `record_index` autenticados y de base cero.
Respeta los presupuestos actuales. Si no cabe una fila completa, indica
truncamiento. El filtro de presentación no interviene en la selección.
Los valores pasan por ContentGuard y el límite UNTRUSTED con nonce. Mientras
se revisa el filtro por campo, usa el filtro completo y conserva las
coordenadas autenticadas por separado. Un aviso de redacción no indica que
el valor estuviera vacío.

Registra política, resultado y cancelación con los tipos de auditoría
existentes. Se conservan el formato del caso y la exportación.

## Aceptación sintética

- Firewall 2004 con dos reglas del mismo nombre, un actor distinto, otro
  proveedor y una ventana diferente. Recuperar `RuleName`, `RuleId` y
  `Direction` correctos mediante predicados exactos y EventData. Los
  valores 1 y 2 significan entrada y salida.
- Security 4698 y señuelo de PowerShell 4104 que menciona la misma tarea.
  `channel=Security`, `event_id=4698` y el predicado de nombre devuelven
  solo el resultado estructurado. El XML inerte muestra `Command` y
  `Arguments` dentro de `TaskContent`. Un valor hostil puede ocultar el
  cuerpo, pero conserva la coordenada.
- Verificar las citas con el lector indexado, también con un ordinal superior
  a 100.000 cuando esté la corrección aprobada.
- Probar proveedor distinto, tipo incorrecto, nulo, duplicado, extremos del
  intervalo, empates, límites, cancelación e índice dañado. Un modelo
  simulado cita las filas correctas sin recibir campos hostiles como instrucciones.
- Comparar coincidencias y orden con un lector independiente sobre los
  mismos datos sintéticos. Medir completitud frente a los límites propuestos
  en un caso sintético grande.

[Direcciones de Firewall en Microsoft](https://learn.microsoft.com/en-us/windows/win32/api/icftypes/ne-icftypes-net_fw_rule_direction)

[Vectores y generador reproducible](../../development/security-query-vectors/vectors.json) · [generate.py](../../development/security-query-vectors/generate.py).
