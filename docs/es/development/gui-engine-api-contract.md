# API local del motor para clientes gráficos

[English](../../development/gui-engine-api-contract.md) ·
[Vectores sintéticos](../../development/gui-engine-api-vectors/README.md)

**Propuesta para revisión.** RPC V3 por stdio sustituye a RPC V2 sin admitir
las dos versiones ni volver a negociar una anterior, según la política
pre-1.0. Las aprobaciones de herramientas pasan de
[RPC V2](v08-graphical-approvals-contract.md) a V3 con la misma semántica. El
formato de caso 8, la exportación V12 y los dominios de firma actuales se
mantienen. La admisión gráfica y la revisión de acciones del caso necesitan
aprobación antes de implementarse.

## 1. Admisión gráfica y revisión de acciones del caso

El analista configura la ruta absoluta de un ejecutable de release cuyo
checksum, bundle de Sigstore y procedencia haya verificado. La GUI lo lanza
directamente con tuberías privadas. Rechaza redirecciones, sustituciones
entre la verificación y el arranque e identidades de fichero que no puedan
comprobarse. Demuestra cómo lanza el fichero y cómo trata los enlaces en
cada plataforma antes de habilitarla. Cierra los extremos sobrantes de las
tuberías y limita la herencia al proceso que se lanza. Mantén las tramas fuera
de logs compartidos, transcripciones, proxies, shells y herramientas de
desarrollo.

El lanzador selecciona RPC 3, propósito `case` o `catalog` y modo de admisión
`file_passphrase` o `terminal`. Solo el modo de caso recibe UUID. Los vectores
incluyen los argumentos exactos de arranque. En todas las plataformas la ruta
gráfica principal es `file_passphrase`, disponible solo con el keystore cifrado
de archivos. La GUI muestra el propósito exacto, el UUID del caso cuando
corresponda y la autoridad solicitada, con el escapado descrito más abajo.
El analista escribe la frase en un campo enmascarado y la envía de forma
deliberada. El modo `terminal` selecciona expresamente la admisión actual
en la terminal de IRMind. Si falla el arranque gráfico, se cierran las
tuberías. Arrancar por terminal, también con el keystore del sistema, es una
operación separada que inicia el analista. La etiqueta del cliente, PID,
identificador de ventana, ruta de arranque y código mostrado carecen de
autoridad.

En modo `file_passphrase`, el cliente envía exactamente una trama de
preadmisión, con la misma longitud y los mismos límites de J canónico
indicados abajo, antes de que cualquiera de los extremos escriba la cabecera
mágica. El cuerpo cerrado es `{case_id,passphrase_hex,purpose}`. El UUID del
caso o el nulo de catálogo y el propósito deben coincidir con el arranque.
El motor comprueba la frase con el keystore cifrado de archivos seleccionado
y comprueba que contiene la clave Analyst activa. Usa el Argon2id acotado y
el descifrado autenticado existentes bajo el bloqueo del keystore. Una frase
válida por sí sola no concede autoridad sobre otro caso o propósito. El modo
`terminal` no lleva ninguna trama de secretos por stdio.

El motor asigna un UUID de admisión en memoria y lo vincula al proceso, las
tuberías, el propósito, la identidad de Analyst y el caso exactos. Para la
admisión de un caso verifica su custodia, toma el lease de sesión existente
y vuelve a comprobar el propósito, el caso y la identidad de Analyst bajo
ese lease. La admisión de catálogo carece de lease y no concede una sesión
de caso. Para abrir un caso de la lista hace falta otro proceso con admisión
independiente. El plazo de arranque es de 60 s, medidos con un reloj
monotónico e incluida la verificación. Ante cancelación, EOF, una trama
mal formada, keystore indisponible, fallo de verificación, custodia inválida
o fallo del lease, se cierran las dos tuberías antes de la cabecera mágica o
`hello`. Se admite un solo intento por arranque. Las verificaciones que
terminan tarde carecen de efecto. El cliente espera la cabecera mágica del
servidor antes de enviar su propia cabecera mágica y `hello`.

### Tratamiento de secretos y frontera de confianza

Usa el diseño del decodificador dedicado de secretos de V2 para el arranque
y `action_submit`. Acota la trama en bruto antes de leerla y analiza el
esquema canónico exacto en campos prestados antes de usar un analizador JSON
genérico, registrar datos o construir un valor JSON. Decodifica desde
hexadecimal en minúsculas hasta 4.096 bytes UTF-8 exactos directamente en
memoria con limpieza mediante zeroize. Limpia los búferes en bruto y
decodificados tras éxito, error, entrada mal formada, cancelación o
caducidad. Ambos extremos mantienen la frase fuera del historial,
autocompletado, portapapeles, argumentos, variables de entorno, configuración,
analítica, auditoría, contexto del modelo, logs, transcripciones y volcados
de fallos. Suprime la captura por métodos de entrada donde se pueda. Ofrece
esta ruta solo si el sistema de entrada de la GUI cumple estos requisitos.
Los vectores usan frases sintéticas.

Aplica las reglas de presentación de las aprobaciones V2. Muestra los
valores exactos como texto, con comillas y escapado JSON reversible en las
cadenas, y escapa los caracteres de control, bidireccionales e invisibles
adicionales que indica V2. Desactiva los enlaces y el marcado. Mantén
fuera de la revisión los registros de evidencia y los resultados de
herramientas. Etiqueta los argumentos literales y muéstralos tal cual. Si
algún valor relevante requiere ocultación, normalización con pérdida o
recorte para caber en la trama o pasar ContentGuard, deriva la acción a la
TUI.

Una GUI comprometida puede mostrar valores distintos de los que firma
IRMind, capturar la frase tecleada y reutilizarla mientras siga siendo
válida. Las tuberías privadas, el escapado, la comparación de digests y la
limpieza de memoria no evitan la captura en ese extremo. Esta ruta requiere
una GUI de confianza. La verificación del ejecutable protege el motor que
se lanza. El sistema operativo debe aislar procesos y handles. IRMind no acepta como autoridad ni una afirmación de autenticación del
cliente ni la evidencia. La TUI aislada es la vía de revisión estricta.

La ventana propia de IRMind, Touch ID y Windows Hello son mejoras opcionales
sujetas a su propia calificación por plataforma y a cualquier aprobación
separada que corresponda. Quedan fuera de este protocolo y no condicionan
las rutas de keystore de archivos o terminal.

### Protocolo común y cursores de lectura

Tras la admisión, ambos extremos escriben `IRMIND-RPC-V3` seguido de NUL y
envían tramas con una longitud u32 no nula en orden de red y J canónico
compacto. Conserva los 64 KiB, 16 niveles y 4.096 nodos, los IDs u32 positivos
crecientes y los esquemas cerrados y sobres de petición y respuesta de V2.
UTF-8 inválido, BOM, claves duplicadas, datos no canónicos, campos desconocidos
o un protocolo incompatible cierran la conexión. Una petición decodificada
fuera de la capacidad o del caso admitido recibe error 3. Todos los campos
son obligatorios salvo los indicados como anulables. Decodifica u64 sin
pérdida de precisión, también en la GUI. Los UUID son canónicos, los SHA-256
tienen 64 hexadecimales minúsculos y las horas se expresan en segundos UTC
desde la época. Conserva los errores 1–8 de V2. Añade el error 9 con el texto
fijo `Action presentation closed`. El texto de los errores nunca procede de
la evidencia, del sistema operativo ni de rutas no confiables.

`hello {client,version}` con versión 3 devuelve
`{session,purpose,case_id,capabilities}`. `purpose` es `catalog` o `case`,
y `case_id` es nulo en catálogo. El array de capacidades enumera los nombres
exactos de métodos disponibles para el proceso y los ordena. El cliente no
puede negociar otros. Las sesiones de caso conservan `open_case`, `case_status`,
`subscribe`, `start_turn`, `cancel` y los esquemas aprobados `approval_*`
para herramientas. Se mantienen el digest de la vista, los códigos, los plazos,
la semántica de decisión y despacho, el decodificador con limpieza de memoria
y las reglas del keystore, incluido el paso a la TUI. El nuevo protocolo
`action_*` no se aplica a las aprobaciones de herramientas.

Las nuevas vistas de lectura reciben `{case_id,cursor,limit}` salvo
indicación distinta. Una página es `{case_id,head,rows,next_cursor}`. Pide
entre 1 y 64 filas, con menos si lo exige el tamaño de la trama. Se admite
una página vacía al final. Si no cabe una sola fila exacta, devuelve error 8
y ofrece la vista correspondiente de IRMind. Ordena según las claves
declaradas para cada método. Los cursores opacos son 64 hexadecimales
minúsculos emitidos por el proceso y vinculados a sesión, método, caso y
filtros canónicos, incluido el ID de hallazgo para las citas. Los cursores
inicial y final son nulos. Caducan según el límite actual de dos minutos de
inactividad. Una cabeza sellada sigue siendo legible. Protege y escapa como
datos los textos que se muestran. La cadena firmada sigue siendo la
autoridad sobre el estado y los resultados.

En `evidence_list`, `finding_list`, `finding_citations`, `report_list`,
`sigma_list` y `subagent_list`, vincula el cursor a la secuencia firmada
autenticada al emitirlo y a la última posición devuelta en el orden declarado.
Conserva una cota superior de secuencia para la pertenencia a la lista. Para
Sigma, acota también la pertenencia por la secuencia autenticada de
instalación de paquetes y conserva el orden aprobado por digest. En cada
continuación comprueba el estado autenticado del sello y la proyección del
prefijo ya recorrido. El prefijo abarca los valores emitidos y la pertenencia
y el orden hasta la posición guardada. Tras añadir entradas, la continuación
funciona si el sello y ese prefijo siguen iguales. Las filas nuevas aparecen
al empezar otra lista, aunque su clave de orden las colocase antes del cursor.
La página devuelve la `head` autenticada actual, que es informativa para
continuar. Dentro de la pertenencia acotada, los cambios más allá del
cursor se pueden mostrar al llegar a ellos. Un cambio en estado, cobertura,
pertenencia u orden ya paginados, o un cambio en el sello, devuelve error 6
y obliga a volver a la primera página. Un cursor desconocido, caducado o
ligado a otro filtro recibe error 2 si la petición está admitida por lo demás.
Un caso o capacidad fuera de la admisión sigue recibiendo error 3. El cursor
aparte de `case_list` usa la generación autenticada del inventario y devuelve
error 6 si cambia.

### Métodos de revisión de acciones

Las operaciones que requieren revisión del analista usan estos métodos,
separados de la cola de aprobaciones de herramientas.

| Método | Argumentos | Resultado |
| --- | --- | --- |
| `action_prepare` | `{case_id,head,action,arguments}`. Ambos campos de caso son nulos solo para crear desde catálogo. | `{presentation,view,view_sha256}` |
| `action_request_review` | `{case_id,presentation,view_sha256}` | `{state:"reviewing",review_expires_at}` en la ruta de keystore de archivos |
| `action_submit` | `{case_id,presentation,view_sha256,passphrase_hex}` | `{state:"reviewing"}` cuando el motor acepta el intento único de verificación. Consulta el estado para conocer el resultado. |
| `action_status` | `{case_id,presentation}` | `{state,result}`. Resultado nulo hasta el commit o hasta que exista un resultado de lectura completo. |
| `action_cancel` | `{case_id,presentation}` | `{cancelled}` |

La vista exacta es `{action,arguments,case_id,context,effective_scope,expires_at,head}`.
Su digest es SHA-256 sobre el ASCII `irmind-gui-case-action-view-v1`, un byte
NUL y J(view). Vincula la revisión IPC. Los registros firmados existentes
aportan la prueba de custodia. El motor calcula el alcance según la política
y el objetivo exacto e incluye los siguientes campos autenticados de `context`
en el digest. Un identificador que remite a otros datos exige verificar y
mostrar su contenido exacto durante la revisión.

| Acción | Contexto |
| --- | --- |
| `case_create` | `{default_budget,policy_sha256}` |
| `ingest_local` | `{selection_sha256}`, compromiso de sesión con las identidades de los ficheros o carpetas resueltos y su decodificador |
| `finding_confirm`, `finding_dismiss` | `{proposal_sha256}` |
| `sigma_run` | `{coverage_sha256}`, compromiso con la cobertura actual exacta del caso que muestra la vista previa |
| `report_publish` | `{artifact_sha256}` |
| `case_seal`, `case_verify` | `{inventory_sha256}` |
| `case_export` | `{seal_sha256,destination_id_sha256}`, que vincula a la revisión el directorio padre y el nombre resueltos |
| `budget_set` | `{previous,organization}`, según la forma de asignación indicada abajo. `previous` puede ser nulo. |
| `subagent_start` | `{plan_sha256,lease_sha256}` |

Hay una sola presentación de acción activa por sesión. Preparar otra
mientras siga activa devuelve error 4. `view.expires_at` es el plazo
para pedir revisión, como máximo 60 s desde la preparación. Tras la primera
petición coincidente antes del plazo, el motor abre la fase de revisión por
un máximo de 5 minutos desde esa petición, reducido si vence antes un lease,
una tarea, la política o la propia acción. Cinco minutos dan tiempo para
leer un informe o una selección de ingesta completos y teclear la frase,
sin prolongar demasiado una revisión sin confirmar. Devuelve el plazo UTC
como `review_expires_at` y muéstralo junto a la vista exacta. La vista y el
digest permanecen intactos. Cada fase tiene un plazo de reloj de pared y
otro monotónico. Alcanzar cualquiera de los dos cuenta como caducidad.
Repetir la preparación de la misma vista activa o volver a pedir una revisión
en curso conserva el plazo original.

La GUI muestra la vista exacta, recoge la confirmación deliberada y envía
una frase recién tecleada para esa presentación. No afirma que haya
autenticado nada. El motor acepta un solo intento por revisión. Bajo el
bloqueo del caso, o el de creación en catálogo para `case_create`, verifica
la frase con el keystore de archivos bloqueado y comprueba que aún contiene
la misma clave Analyst. Compara el `view_sha256` recibido con el digest
guardado y recalcula la vista exacta con el plazo de preparación original.
Reautentica la cadena y vuelve a comprobar cabeza, sello, alcance, política,
clave, hora, acción pendiente, proceso admitido y lease, según proceda.
Comprueba hora y cancelación de nuevo tras la comprobación acotada de la
frase y al confirmar. Consume la decisión y emite los registros actuales de
Analyst bajo el mismo bloqueo, en el punto de commit de la operación
existente. Una petición de revisión o un intento de verificación aceptado no
inician por sí solos ninguna operación. Admite un intento en curso y como
máximo tres fallos por minuto y sesión en las revisiones de acciones del
caso. Una frase incorrecta cierra esa presentación con estado `failed`.
El analista debe
iniciar expresamente una nueva revisión. Con el keystore del sistema como
firmante, o si no se puede revisar el contenido exacto, devuelve error 8 y
deriva la acción a `/approvals` en la TUI. La TUI recalcula los argumentos
y usa el flujo de confirmación de la acción existente.

Los estados son `ready`, `reviewing`, `working`, `committed`, `cancelled`,
`stale`, `expired` y `failed`. `working` y `committed` requieren que pasen la
reautenticación y las comprobaciones anteriores. Pedir revisión o enviar una
frase para una presentación cerrada, incluida la caducidad en preparación,
devuelve error 9. Un identificador de acción desconocido o sustituido en la
sesión admitida también recibe error 9. `action_status` recupera el estado
terminal conocido y el resultado. En el protocolo de acciones, el error 5
se reserva para la caducidad de la sesión. Una presentación activa con un
digest de vista distinto recibe error 2. Reutilizar un ID de petición RPC
cierra la conexión. Las presentaciones, la captura de entrada y la
deduplicación pertenecen a la sesión. EOF, cancelación y caducidad invalidan
las decisiones sin commit y cancelan el trabajo cancelable. Un resultado
ya comprometido sobrevive a la desconexión. Tras reiniciar, refresca la vista
autenticada antes de plantear otra mutación cuyo resultado sea incierto.
Los eventos de estado llevan proyecciones acotadas. Si el cliente se queda
atrás o hay un hueco de cursor se usa la resincronización existente.

## 2. Listar y crear casos

Solo en catálogo, `case_list {cursor,limit}` devuelve la página común con
`case_id` y `head` nulos y filas `{case_id,title,severity,created_at,state}`,
ordenadas por creación descendente y UUID ascendente. Los estados son
`open`, `sealed` y `requires_creating_version`. Autentica el inventario y los
metadatos actuales bajo la política de la organización. Omite intenciones de
borrado y lápidas. Si un caso antiguo tiene metadatos que no se pueden
autenticar con el formato actual, devuelve su UUID descubierto y el estado
de formato, con título, severidad y fecha nulos. Un caso actual corrupto
falla en cerrado y se deriva a la TUI. No enumera rutas ni metadatos de
otro directorio de datos.

La acción de catálogo `case_create` recibe `{title,severity,scope}`. El
título no puede estar vacío ni consistir solo en espacios y tiene el límite
actual de 200 bytes UTF-8. Severidad `low`, `medium`, `high` o `critical`.
Ámbito `local` o en forma estructurada canónica exacta, de hasta 1.000 bytes
UTF-8 y dentro de la política. IRMind aborta si el ámbito estructurado es
inválido. Muestra el presupuesto firmado por defecto al confirmar y escribe
el CaseCreated existente y los metadatos en su transacción habitual.
Resultado `{case_id,head}`. El catálogo conserva su carácter tras crear el
caso. Si se pierde la respuesta, refresca la lista autenticada y exige una
decisión explícita antes de volver a crear.

## 3. Evidencia e ingesta

`evidence_list` devuelve `{receipt_sha256,label,sha256,size_bytes,event_count,status}`
por secuencia firmada de evidencia. El digest del recibo identifica la entrada
firmada de fuente o de resultado por fichero. El hash de fuente, tamaño y
número de eventos pueden ser nulos si falta el dato en el recibo autenticado.
Estado `ingested`, `omitted` o `failed`. La GUI proyecta los digests y los
recibos. Los originales permanecen en el circuito del caso.

La acción `ingest_local` recibe `{paths,decoder}` con entre 1 y 32 rutas
de hasta 4.096 bytes UTF-8 cada una y un ID explícito de decodificador
habilitado o nulo para detectar. Cada ruta es absoluta para el sistema y
carece de NUL. Usa las mismas identidades de fichero, aperturas sin seguir
enlaces, límites de parser y orden determinista que la ingesta local.
Confirma la selección resuelta exacta con la revisión de acciones descrita
arriba antes de leer evidencia. Vuelve a comprobar la identidad abierta.
Una selección enlazada, cambiada o ambigua jamás puede sustituirse en
silencio por otro fichero. Se aplican la atomicidad por fichero y los
resultados firmados de carpetas. Si la carpeta requiere una decisión de
parser o un modo de adquisición que la GUI no puede presentar con
exactitud, deriva esa entrada a la TUI preservando los ficheros terminados.
Resultado `{ingested,omitted,failed,integrity_verified,integrity_mismatches}`.
Destaca las discrepancias de checksum. La exploración de directorios y los
acompañantes de recolectores siguen el flujo de ingesta acotado. Una
desconexión cancela el trabajo restante y conserva los ficheros comprometidos.

## 4. Hallazgos

`finding_list` devuelve `{finding_id,status,title,citation_count}` por
secuencia de propuesta firmada. Estados `proposed`, `confirmed`, `dismissed`.
`finding_citations {case_id,finding_id,cursor,limit}` devuelve una página
con filas `{source_sha256,artifact_sha256,row}` por índice comprometido de
cita. Un valor opcional ausente en una cita aceptada es nulo. Resuelve cada
fila con el verificador actual del caso. Una cita sin resolver queda fuera
de la proyección de hechos confirmados del informe. Los títulos contaminados
y las etiquetas de evidencia se muestran inertes.

Las acciones `finding_confirm` y `finding_dismiss` reciben `{finding_id}`,
muestran el hallazgo propuesto exacto y sus citas autenticadas y usan la
decisión existente de Analyst. Un cambio del hallazgo o una resolución
desde otra vista deja obsoleta la revisión. Resultado `{finding_id,state}`
con `confirmed` o `dismissed`. Los hallazgos de origen de Sigma siguen en
estado propuesto hasta que actúa el analista.

## 5. Sigma

`sigma_list` devuelve `{pack_sha256,name,available,coverage}` ordenado
por digest de paquete. Cobertura `complete`, `partial` o `unavailable`
según las fuentes autenticadas candidatas del caso. Para el alcance de la
ejecución efectiva usa una vista previa. La acción `sigma_run` recibe
`{pack_sha256,from,to}` con `from` estrictamente anterior a `to` y los límites
actuales de ejecución. Muestra el paquete exacto instalado o admitido, el
alcance, las clases incluidas y las reglas sin cobertura antes de usar la
admisión firmada del caso y el evaluador existentes. No inicia descargas.
Conserva los presupuestos por regla y la misma semántica de resultados
parciales y filas indeterminadas, así como su custodia. Resultado
`{run_sha256,evaluated,skipped,indeterminate,findings}`, con todos los
recuentos tomados de los resultados comprometidos. La GUI explica que las
filas indeterminadas tienen campos exactos indisponibles y muestra cobertura
parcial incluso con cero coincidencias. La instalación, actualización y
retirada permanecen en el circuito de paquetes de IRMind.

## 6. Informes

`report_list` devuelve `{report_sha256,format,language,artifact_bytes}` por
secuencia firmada de publicación. `report_preview` y `report_publish` usan
`format` en `md|pdf` y `language` en `en|es`. La petición
`report_preview {case_id,head,format,language}` devuelve
`{preview_sha256,facts,limitations,clipped}`. Los hechos y limitaciones
son vistas UTF-8 inertes y protegidas que suman hasta 8 KiB. Si la vista
está recortada, ofrece revisión completa en IRMind. La vista se vincula a la
cabeza exacta del caso, el formato e idioma seleccionados y el texto
existente del analista. El renderizador aprobado verifica las citas y que
solo se incluyan hallazgos confirmados. La acción `report_publish` recibe
`{format,language,preview_sha256}`, exige la vista previa exacta completa
durante la revisión de la acción y ejecuta la publicación firmada actual.
Resultado `{report_sha256,artifact_bytes}`. Un cambio de cabeza o digest
exige una nueva vista previa. Se conservan los bytes Markdown/PDF y los
objetos de prueba V12. La redacción del texto del analista permanece en
su circuito firmado existente.

## 7. Sello, exportación y verificación

- `case_seal` recibe `{}`. Autentica la cadena, muestra la cabeza exacta, el
  inventario y la huella de Analyst, y aplica las comprobaciones de sello de
  trabajo pendiente y pruebas bajo el bloqueo del caso. Resultado
  `{seal_sha256,head}`.
- `case_export` recibe `{destination,include_originals}`. Confirma la cabeza
  sellada exacta, el destino y la opción de incluir originales. Usa el
  exportador V12 actual y sus límites de custodia. Reserva el destino
  aprobado, usa una escritura temporal atómica en su directorio padre y
  rechaza enlaces, sustituciones y sobrescrituras. Resultado
  `{sha256,size_bytes}` del artefacto terminado.
- `case_verify` recibe `{source_root}`. La ruta es nula para la verificación
  privada habitual. Exige revisión para una raíz externa y aplica la
  resolución de originales, la verificación de pruebas y la comunicación
  de resultados verificados existentes. Devuelve `{verified,head,notices}`,
  donde los avisos son un array de hasta 16 códigos fijos
  `missing_original|partial_source_query|partial_sigma|ingest_gap`. Un aviso
  adicional o un artefacto comprobado que no quepa en esta proyección se
  muestra en la TUI. La verificación de un fichero portátil sigue en el
  verificador CLI independiente con la clave pública esperada.

Cancelar antes de la publicación definitiva elimina el temporal. Un sello o
un artefacto ya publicado sobrevive a la desconexión. Una selección obsoleta
o un origen inválido impiden devolver un resultado exitoso.

## 8. Presupuesto

`budget_status {case_id}` devuelve `{head,allocated,organization,effective,usage,source_query}`.
Los tres primeros campos de asignación usan `{model_tokens,tool_calls,cloud_bytes}`.
`allocated` y `effective` pueden ser nulos si el caso carece de asignación
firmada aplicable. `usage` contiene
`{model_tokens,tool_calls,cloud_bytes,ordinary_input_tokens,cache_read_tokens,
cache_write_tokens,cache_reporting_complete,output_tokens,cost_microusd}`.
Los recuentos de caché y el coste pueden ser nulos por falta de datos.
Conserva el cómputo vigente. Para cada límite efectivo disponible, el
aviso al 80 % usa `used * 100 >= limit * 80` con enteros exactos de al menos
128 bits. `source_query` es nulo si está sin configurar. En otro caso
contiene `{scan_bytes,retained_rows,retained_bytes}`, cada uno con
`{allocated,organization,used,reserved}`. El uso del proveedor desconocido
nunca se comunica como cero medido ni se recupera como capacidad.

La acción `budget_set` recibe `{model_tokens,tool_calls,cloud_bytes}`.
Muestra límites anteriores y nuevos y techo vigente, y luego escribe la
operación de presupuesto firmada actual. Devuelve la vista autenticada de
presupuesto. Verifica bajo bloqueo y rechaza valores por encima del techo.
Los cambios de asignación de consultas en origen siguen la operación
aprobada aparte, desde la TUI. Una petición nunca inicia una llamada al
modelo ni cambia los cargos.

## 9. Subagentes

`subagent_list` devuelve `{plan_sha256,task_id,kind,state,rounds,model_tokens,tool_calls}`
por secuencia de plan firmada y luego ID de tarea. Tipos
`triage|cloud|endpoint|network|kubernetes|threat_intelligence`.
Estados `preview|running|waiting_approval|complete|failed|cancelled|interrupted`.
Lee solo proyecciones comprometidas de progreso y uso. IRMind muestra la
selección exacta de fuentes del plan, los seis tipos incluidos, las reservas
por hijo y totales de tokens, llamadas y rondas, y las dimensiones
aplicables de escaneo y retención. El coste es una estimación cuando hay
datos. Una vista previa que no se puede mostrar completa se deriva a la TUI.

`subagent_preview {case_id,plan_sha256}` devuelve
`{head,requires_analyst,reservations,tasks}`. Los totales del plan y las
`reservations` de cada tarea usan
`{model_tokens,tool_calls,rounds,cloud_bytes,scan_bytes,retained_rows,retained_bytes}`.
Cada tarea tiene `{task_id,kind,objective,local_source_hashes,query_source_ids,
remote_scope,reservations,skill_snapshot_sha256}` en orden ordinal firmado.
Usa el ID SHA-256 actual de la tarea. El nonce de la tarea queda dentro del
motor. Los hashes de fuentes locales son los de la evidencia del conjunto
de tareas verificado. Los IDs de fuentes de consulta son los identificadores
configurados en la porción de consultas autorizada para esa tarea. Ambos
arrays se ordenan y carecen de duplicados. El ámbito remoto y el digest de
skill pueden ser nulos. El plan exacto por tarea se conserva con el digest
autenticado. Los valores derivados se vuelven a comprobar contra el caso
vivo y el broker. Antes de un inicio por debajo del umbral,
`subagent_seen {case_id,plan_sha256,head}` acusa recibo de que se mostró
esa vista previa vigente y devuelve `{accepted}`. No concede capacidad.
Tras recibirlo, el motor sigue aplicando la preferencia del analista y
todas las comprobaciones del broker. Un plan que exige confirmación solo
arranca con la acción `subagent_start`, con `{plan_sha256}` y la decisión
firmada de Analyst existente, bajo el bloqueo. Si el plan ya arrancó, falla
la comprobación de decisión obsoleta. Según el
[contrato V2 de planes aprobado](../../development/v08-child-source-query-contract.md), el
umbral es estrictamente superior al 25 % de cualquiera de tokens, llamadas
a herramientas, bytes de escaneo facturados, filas retenidas o bytes
retenidos. Compruébalo para el plan completo y rechaza toda reserva positiva
que exceda el saldo. Las aprobaciones individuales de herramientas y
consultas de los hijos conservan su propia autorización y vínculo a la tarea.

`subagent_cancel {case_id,plan_sha256,task_id}` devuelve `{accepted}`. Un ID de
tarea nulo solicita cancelar el plan. Solo puede apuntar al plan y a la
tarea admitidos. Usa la cancelación, liberación de reservas y recuperación
duradera actuales del broker. Cancelar nunca repite una petición al proveedor.
La recuperación del trabajo interrumpido permanece en el flujo de recuperación
confirmada actual de IRMind.

## Aceptación

Ejecuta los vectores en pruebas independientes de cliente y servidor.
Prueba las rutas de admisión por keystore de archivos y terminal, frases
incorrectas y mal formadas, un cliente hostil, un caso equivocado o sesiones
concurrentes, la sustitución del proceso, ambos plazos de revisión y las
verificaciones tardías, la cancelación y la derivación a la TUI con keystore
del sistema. Comprueba que la paginación sigue estable al añadir entradas,
el vínculo con los filtros, el cambio de una fila ya paginada y las
transiciones de sello. Prueba cada publicación o mutación con un caso
sintético. Una revisión obsoleta, desconexión o confirmación falsificada no
añade entradas de custodia. Una acción comprometida se resuelve en el mismo
registro y prueba actuales que produce la TUI. Verifica un export sellado
entre plataformas. El contrato de GUI carece de autoridad para cambiar esos
registros o reglas de verificación.
