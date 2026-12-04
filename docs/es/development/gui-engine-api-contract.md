# API local del motor para clientes gráficos

[English](../../development/gui-engine-api-contract.md) ·
[Vectores sintéticos](../../development/gui-engine-api-vectors/README.md)

**Propuesta para revisión.** Se propone RPC V3 por stdio. La referencia es el
caso 8, la exportación V12, los dominios de firma actuales y las aprobaciones
existentes de [RPC V2](v08-graphical-approvals-contract.md). Los sobres V3, los
métodos nuevos y la superficie nativa se someten a aprobación antes de programarlos.

## 1. Admisión gráfica sin terminal

El analista configura la ruta absoluta de un ejecutable de release cuyo checksum,
bundle Sigstore y procedencia haya verificado. La GUI lo lanza directamente con
tuberías privadas. Rechaza redirecciones, sustituciones entre la verificación y
el arranque e identidades de fichero que no puedan comprobarse. Para habilitar una
plataforma, demuestra su apertura y tratamiento de enlaces. Cierra los extremos
sobrantes y limita la herencia al proceso que se lanza.

El lanzador propuesto selecciona RPC 3, propósito `case` o `catalog` y modo
de admisión `native` o `terminal`. Solo el modo de caso recibe UUID. Los vectores
incluyen los argumentos de arranque propuestos. El modo de terminal pide
expresamente la interacción actual de IRMind. Ante un fallo nativo, el proceso
termina y la GUI ofrece otro arranque por terminal o el traspaso a la TUI.
La etiqueta del cliente, PID, ventana, ruta de arranque y código mostrado carecen
de autoridad.

Antes de emitir tramas, IRMind abre su propia confirmación local con el propósito,
UUID del caso cuando corresponda y autoridad disponible. Escapa los textos
siguiendo el contrato de aprobaciones gráficas. Exige una decisión deliberada
y comprueba la identidad de Analyst con el keystore actual. Vincula en memoria
un UUID de admisión con el proceso, tuberías, propósito, identidad y caso exactos.
Para admitir un caso, autentica su custodia, toma su lease y vuelve a comprobar
el propósito y caso mostrados. La admisión de catálogo carece de lease y requiere
un nuevo proceso con admisión independiente para abrir un caso.

El plazo de arranque es de 60 s con reloj monotónico. Cancelación, EOF, keystore
indisponible, falta de escritorio, custodia inválida o fallo del lease cierran
las tuberías antes del hello. Se descartan callbacks tardíos.

| Plataforma | Superficie propuesta de IRMind y condición de activación |
| --- | --- |
| macOS | Ventana y contexto de autenticación propios de IRMind. Valida propiedad, texto exacto y cancelación en Intel y Apple Silicon. Touch ID sigue sujeto a su validación nativa aparte. La ruta de terminal sigue disponible cuando falten esos requisitos. |
| Windows | HWND propio de IRMind en primer plano en el escritorio interactivo. Valida vínculo del aviso a esa ventana, cancelación e intentos de confirmación por otro proceso local. Windows Hello, si se elige, requiere su ruta de Windows 11 ya cualificada. Hasta validarlo, usa la terminal. |
| Linux | Valida una superficie de escritorio confiable y el desbloqueo del keystore cifrado de archivos dentro de IRMind. Una ventana genérica, un comando de diálogo externo o un token que aporte la GUI no bastan. Los entornos sin cualificar usan la terminal. |

Un cliente hostil puede simular una ventana y leer lo que escriba el analista
en ese cliente. El lanzador verificado protege el fichero que arranca y el
sistema operativo debe aislar procesos, tuberías y escritorio. La garantía
depende de que el proceso de IRMind, el escritorio y el keystore sean confiables.
La ruta nativa solo se habilita con pruebas de esa frontera. Para entornos
suplantables se usa la TUI. Sigue aplicándose la reautenticación de cada
aprobación gráfica de herramientas y su modelo de confianza. Las credenciales
de arranque quedan en IRMind. Los puertos, toolkits y bindings de autenticación
nativa requieren una decisión aparte.

### Protocolo común y revisión de acciones

Tras la admisión, ambos extremos escriben `IRMIND-RPC-V3` seguido de NUL.
Las tramas llevan una longitud u32 no nula en orden de red y J canónico
compacto. Conserva los 64 KiB, 16 niveles y 4.096 nodos, los IDs u32 positivos
crecientes y los sobres cerrados de V2. UTF-8 inválido, BOM, claves duplicadas,
estructura no canónica, campos desconocidos o protocolo incompatible cierran
la sesión. Una petición decodificada que excede la capacidad o el caso admitido
recibe error 3. Todos los campos son obligatorios salvo los indicados como
nulos. Decodifica u64 sin pérdida de precisión, también en la GUI. UUID
canónico, SHA-256 en 64 hexadecimales minúsculos y tiempo en segundos
UTC desde la época. Conserva los errores 1–8 de V2, con mensajes fijos.

`hello {client,version}` con versión 3 devuelve
`{session,purpose,case_id,capabilities}`. `purpose` es `catalog` o `case`,
y `case_id` es nulo en catálogo. Las capacidades son los nombres de método
exactos ordenados. Una sesión de caso conserva `open_case`, `case_status`,
`subscribe`, `start_turn`, `cancel` y los esquemas `approval_*` para
herramientas. Sus secretos siguen pasando por el decodificador dedicado con
limpieza de búferes y las reglas actuales del keystore.

Las listas de caso reciben `{case_id,cursor,limit}` salvo indicación distinta.
Una página es `{case_id,head,rows,next_cursor}`, con límite solicitado de 1–64
filas y menos filas si lo exige el tamaño de la trama. Una página final puede
estar vacía. Una sola fila que no quepa se deriva a IRMind con error 8. Aplica
el orden de cada método. Los cursores opacos son 64 hexadecimales minúsculos
emitidos por el proceso, vinculados a sesión, método, caso, filtro y cabeza
autenticada o generación de catálogo. Los cursores inicial y final son nulos.
Si cambia la revisión, el error 6 pide empezar de nuevo. Caducan según el
límite actual de dos minutos de inactividad. Permite vistas selladas, con texto
filtrado y escapado. La cadena firmada sigue siendo la autoridad.

Las operaciones nuevas que requieren revisión usan estos métodos, separados
de las aprobaciones de herramientas.

| Método | Argumentos | Resultado |
| --- | --- | --- |
| `action_prepare` | `{case_id,head,action,arguments}`. Ambos campos de caso son nulos solo para crear desde catálogo. | `{presentation,view,view_sha256}` |
| `action_request_review` | `{case_id,presentation,view_sha256}` | `{state:"reviewing"}` si IRMind puede abrir su propia superficie cualificada |
| `action_status` | `{case_id,presentation}` | `{state,result}`. Resultado nulo hasta confirmar la operación o completar la lectura. |
| `action_cancel` | `{case_id,presentation}` | `{cancelled}` |

La vista exacta es `{action,arguments,case_id,context,effective_scope,expires_at,head}`.
Su digest es SHA-256 sobre el ASCII `irmind-gui-case-action-view-v1`, un byte
NUL y J(view). Vincula la revisión IPC. El alcance lo calcula el motor según la
política y el objetivo exacto. El contexto autenticado se incluye en el digest.

| Acción | Contexto |
| --- | --- |
| `case_create` | `{default_budget,policy_sha256}` |
| `ingest_local` | `{selection_sha256}`, compromiso de sesión de los ficheros o carpetas resueltos y su decodificador |
| `finding_confirm`, `finding_dismiss` | `{proposal_sha256}` |
| `sigma_run` | `{coverage_sha256}`, compromiso de la cobertura exacta del caso mostrada |
| `report_publish` | `{artifact_sha256}` |
| `case_seal`, `case_verify` | `{inventory_sha256}` |
| `case_export` | `{seal_sha256,destination_id_sha256}` con el nombre y directorio padre resueltos |
| `budget_set` | `{previous,organization}` con la forma de los límites. Previous puede ser nulo. |
| `subagent_start` | `{plan_sha256,lease_sha256}` |

Una referencia a otros datos exige recuperar, verificar y mostrar el contenido
exacto en la revisión. Solo hay una presentación activa por sesión, con hasta
60 s de vigencia. IRMind capta el gesto local, aplica la reautenticación que
corresponda y usa los registros firmados existentes. Abrir la revisión carece
de efecto autorizador. Si la superficie no puede mostrar todo o reautenticar,
el error 8 deriva a la TUI, que recalcula los argumentos.

Los estados son `ready`, `reviewing`, `working`, `committed`, `cancelled`,
`stale`, `expired` y `failed`. `working` y `committed` requieren la
confirmación confiable. La presentación y deduplicación viven en la sesión.
Con el bloqueo actual se vuelven a comprobar cabeza, vista, ámbito, política,
clave, plazo y acción pendiente. Se consume una única vez. Repetir la
preparación devuelve la presentación activa con su plazo original. Pedir
revisión de una presentación en revisión devuelve `reviewing` sin volver a
abrir el diálogo. Si ya terminó, devuelve error 5. `action_status` recupera
el resultado. Reutilizar un ID de petición RPC cierra la conexión. EOF y
caducidad invalidan decisiones pendientes y
cancelan el trabajo cancelable. Un commit ya hecho permanece. Tras reinicio
o estado incierto, consulta la vista autenticada antes de plantear otra acción.
Los eventos son proyecciones acotadas y usan la resincronización existente.

## 2. Listar y crear casos

Solo en catálogo, `case_list {cursor,limit}` devuelve la página común con
`case_id` y `head` nulos y filas `{case_id,title,severity,created_at,state}`,
ordenadas por creación descendente y UUID ascendente. Los estados son
`open`, `sealed` y `requires_creating_version`. Autentica el inventario y los
metadatos bajo la política actual. Omite intenciones de borrado y lápidas.
Si el binario no autentica metadatos de un caso antiguo, devuelve solo el UUID
descubierto y el estado de formato, con título, severidad y fecha nulos.
Un caso actual corrupto falla en cerrado y se deriva a la TUI. El inventario
pertenece al directorio de datos admitido.

La acción de catálogo `case_create` recibe `{title,severity,scope}`. Título
no vacío, hasta 200 bytes UTF-8. Severidad `low`, `medium`, `high` o `critical`.
Ámbito `local` o estructurado canónico, hasta 1.000 bytes y dentro de política.
Se rechaza un ámbito estructurado inválido. Confirma los límites por defecto
y escribe el CaseCreated y los metadatos en la transacción existente.
Resultado `{case_id,head}`. El catálogo sigue siendo catálogo. Si se perdió
la respuesta, refresca la lista autenticada antes de crear otro caso.

## 3. Evidencia e ingesta

`evidence_list` devuelve `{receipt_sha256,label,sha256,size_bytes,event_count,status}`
por secuencia firmada. El digest del recibo identifica la entrada firmada de
fuente o resultado por fichero. Hash de fuente, tamaño y eventos pueden ser
nulos si el recibo carece de ese dato. Estado `ingested`, `omitted` o `failed`. Los originales
se manejan en el circuito del caso.

`ingest_local` recibe `{paths,decoder}`, entre 1 y 32 rutas de hasta 4.096
bytes UTF-8 cada una y un decodificador habilitado o nulo para detectar.
Cada ruta es absoluta para el sistema y carece de NUL.
Confirma en IRMind la selección resuelta y vuelve a comprobar la identidad
al abrir. Aplica las aperturas sin seguir enlaces, límites, orden y atomicidad
por fichero existentes. Ante parser o modo de adquisición que necesite otra
revisión, deriva esa entrada a la TUI preservando los ficheros ya incorporados.
Resultado `{ingested,omitted,failed,integrity_verified,integrity_mismatches}`.
Destaca las discrepancias de checksum. La ingesta usa el recorrido acotado y
los recibos de carpeta vigentes. Una desconexión detiene el trabajo pendiente.

## 4. Hallazgos

`finding_list` devuelve `{finding_id,status,title,citation_count}` por
secuencia de propuesta. Estados `proposed`, `confirmed`, `dismissed`.
`finding_citations {case_id,finding_id,cursor,limit}` devuelve
`{source_sha256,artifact_sha256,row}` por índice comprometido de cita.
Los datos opcionales ausentes son nulos. Resuelve cada fila con el verificador
actual. Una cita irresoluble queda fuera de los hechos del informe. Los textos
de origen se muestran inertes.

`finding_confirm` y `finding_dismiss` reciben `{finding_id}`. Muestran la
propuesta exacta y sus citas autenticadas y usan la decisión de Analyst
existente. Un cambio o decisión concurrente deja obsoleta la vista. Resultado
`{finding_id,state}` con `confirmed` o `dismissed`. Sigma sigue proponiendo
hallazgos de origen pendientes de confirmar.

## 5. Sigma

`sigma_list` devuelve `{pack_sha256,name,available,coverage}` ordenado por
digest. Cobertura `complete`, `partial` o `unavailable` según las fuentes
autenticadas candidatas. `sigma_run` recibe `{pack_sha256,from,to}` con
intervalo creciente y límites existentes. Muestra paquete, alcance, clases
y reglas sin cobertura. Usa la admisión firmada del caso y el evaluador
vigente. Mantén presupuesto, resultados parciales y filas indeterminadas.
Resultado `{run_sha256,evaluated,skipped,indeterminate,findings}` con recuentos
comprometidos. La GUI explica los campos exactos indisponibles incluso cuando
hay cero coincidencias. Instalación, actualización y retirada se mantienen en
el circuito de paquetes de IRMind.

## 6. Informes

`report_list` devuelve `{report_sha256,format,language,artifact_bytes}` por
secuencia firmada. `report_preview {case_id,head,format,language}` devuelve
`{preview_sha256,facts,limitations,clipped}`. Formatos `md|pdf`, idiomas
`en|es`. Hechos y limitaciones suman hasta 8 KiB UTF-8 de vista inerte y
guardada. Si se recortan, lleva a revisión completa en IRMind. La vista se
vincula a cabeza, formato, idioma y textos actuales del analista. El
renderizador aprobado valida citas y hallazgos confirmados.
`report_publish` recibe `{format,language,preview_sha256}`, exige la vista
exacta completa en la superficie de revisión y ejecuta la publicación firmada
actual. Resultado `{report_sha256,artifact_bytes}`. Un cambio exige nueva
vista. Se conservan bytes y objetos de prueba V12. El texto del analista
permanece en su circuito firmado actual.

## 7. Sello, exportación y verificación

- `case_seal {}` muestra cabeza, inventario y huella de Analyst. Autentica
  la cadena y aplica los controles existentes de trabajo pendiente y pruebas
  dentro del bloqueo. Resultado `{seal_sha256,head}`.
- `case_export {destination,include_originals}` confirma el sello exacto,
  destino y originales elegidos. Usa el exportador V12 actual y una escritura
  temporal atómica junto al destino. Rechaza enlaces, sustituciones y
  sobrescrituras. Resultado `{sha256,size_bytes}` del artefacto terminado.
- `case_verify {source_root}` usa nulo para verificación privada habitual.
  Confirma cualquier raíz externa y aplica la resolución y comprobación de
  pruebas actuales. Resultado `{verified,head,notices}`. Los avisos son un
  array de hasta 16 códigos fijos `missing_original|partial_source_query|partial_sigma|ingest_gap`.
  La TUI muestra los detalles no proyectables. La comprobación de un archivo
  portátil sigue en el verificador independiente con clave pública esperada.

Cancelar antes de publicar limpia el temporal. Un sello o artefacto ya
publicado sobrevive a la desconexión. Una selección obsoleta o inválida
impide emitir éxito.

## 8. Presupuesto

`budget_status {case_id}` devuelve `{head,allocated,organization,effective,usage,source_query}`.
Los tres límites usan `{model_tokens,tool_calls,cloud_bytes}`. Allocated y
effective pueden ser nulos si falta asignación firmada. Usage contiene
`{model_tokens,tool_calls,cloud_bytes,ordinary_input_tokens,cache_read_tokens,
cache_write_tokens,cache_reporting_complete,output_tokens,cost_microusd}`.
Caché y coste pueden ser nulos por falta de datos. Conserva el cómputo vigente.
Para cada límite efectivo disponible, el aviso al 80 % usa
`used * 100 >= limit * 80` con enteros exactos de al menos 128 bits.
Source_query es nulo si está sin configurar. En otro caso contiene
`{scan_bytes,retained_rows,retained_bytes}`, cada uno con
`{allocated,organization,used,reserved}`. El uso desconocido carece de
equivalencia con cero medido o capacidad recuperada.

`budget_set` recibe `{model_tokens,tool_calls,cloud_bytes}`. Muestra límites
anteriores y nuevos y techo vigente. Verifica bajo bloqueo antes de la
operación firmada actual. Rechaza valores por encima del techo.
Resultado igual a la vista autenticada. Las asignaciones de consulta en
origen siguen su operación separada y su TUI.

## 9. Subagentes

`subagent_list` devuelve `{plan_sha256,task_id,kind,state,rounds,model_tokens,tool_calls}`
por secuencia de plan y tarea. Tipos `triage|cloud|endpoint|network|kubernetes|threat_intelligence`.
Estados `preview|running|waiting_approval|complete|failed|cancelled|interrupted`.
Proyecta el estado comprometido. IRMind muestra las fuentes exactas, tipos,
totales y asignaciones por hijo, rondas, escaneo y retención donde apliquen.
El coste se estima cuando hay datos. Una vista incompleta se deriva a la TUI.

`subagent_preview {case_id,plan_sha256}` devuelve
`{head,requires_analyst,reservations,tasks}`. Los totales y las reservas de
cada tarea usan `{model_tokens,tool_calls,rounds,cloud_bytes,scan_bytes,retained_rows,retained_bytes}`.
Cada tarea tiene `{task_id,kind,objective,local_source_hashes,query_source_ids,
remote_scope,reservations,skill_snapshot_sha256}` en orden ordinal firmado.
Task_id es el SHA-256 actual de la tarea. Los hashes locales son los del
conjunto de evidencia verificado. Los IDs de consulta son los identificadores
configurados que autorizó la asignación del hijo. Ambas listas se ordenan y
carecen de duplicados. El ámbito remoto y el digest de skill pueden ser nulos.
El digest autentica el plan completo. Antes de un inicio bajo el umbral,
`subagent_seen {case_id,plan_sha256,head}` confirma que se mostró la vista
actual y devuelve `{accepted}`. Ese aviso carece de autoridad. El motor aplica
la preferencia y vuelve a validar el broker. Un plan con confirmación exigida
usa la acción `subagent_start {plan_sha256}` y la decisión firmada existente.
Aplica el umbral estrictamente superior al 25 % de tokens, llamadas, bytes
facturables, filas retenidas o bytes retenidos en todo el plan. Rechaza una
reserva positiva que exceda el saldo. Las aprobaciones individuales conservan
su propia autorización y vínculo a la tarea.

`subagent_cancel {case_id,plan_sha256,task_id}` devuelve `{accepted}`.
Un task_id nulo solicita cancelar el plan. Limita la acción al plan y tarea
admitidos. Usa el broker actual para cancelar, liberar y recuperar.
La recuperación tras interrupción se confirma desde el circuito actual de IRMind.

## Aceptación

Reproduce los vectores en servidor y cliente independientes. Prueba en nativo
cliente hostil, caso equivocado, sesiones concurrentes, sustitución de proceso,
caducidad, controles bloqueados, cancelación y callbacks tardíos. En un caso
sintético, un cambio de vista, desconexión o callback falso previo al commit
carece de efecto en custodia. Una acción comprometida se resuelve en el mismo
registro y prueba actuales que la TUI. Verifica un export sellado de forma
cruzada. El contrato de GUI deja la custodia y sus comprobaciones a IRMind.
