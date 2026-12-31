Traducción de docs/cases.md; si hay diferencias, prevalece la versión en inglés.

# Casos y borrado lógico

Un caso contiene su cadena firmada, referencias a evidencia, grafo Parquet,
snapshots de skills y ramas de subagentes. Los originales externos al directorio
de datos permanecen en sus ubicaciones registradas. Sellar hace inmutable el caso.

## Presupuesto del modelo al crear el caso

En el formulario de caso nuevo, pulsa **F5** para revisar o cambiar la
asignación de tokens. El valor predeterminado es de dos millones. Sin
una política de organización, el analista puede elegir hasta diez millones.
Si hay una política, se aplica su techo. Una asignación más alta puede
aumentar el gasto en el proveedor. La estimación abarca preguntas típicas
y largas según el contexto elegido, y usa el consumo registrado en cuanto
está disponible. IRMind avisa antes de agotar la asignación.

En la línea de órdenes, usa `irmind case new "Investigación" --scope local --show-budget`
para ver la asignación. Puedes añadir `--model-tokens` para comparar otro
valor. Quita `--show-budget` para crear el caso. La asignación se registra
en la cabecera firmada existente.

## Casos de captura

Usa un caso de captura para conservar los totales de red calculados sobre toda la captura al importar. Créalo con `irmind case new --capture "Captura de red" --scope "local only"` o activa los totales con F4 en el formulario de caso nuevo. Importa PCAP o PCAPNG con `irmind ingest <id-del-caso> captura.pcap`. El mismo caso puede contener evidencia de Windows, Linux y CloudTrail.

Los casos de captura se crean solo con ámbito local y usan el formato de caso 13. IRMind v0.8.15 no puede verificarlos ni verificar sus exportaciones. Un caso estándar puede importar una captura con un aviso y una lectura acotada de paquetes, que puede dar resúmenes de red parciales. Un caso existente no se puede convertir. Para obtener los totales, crea un caso de captura local e importa allí los originales.

## Reapertura de casos grandes y consolidación del índice

Al abrir un caso se autentica su historial de custodia. El panel lateral carga
la cronología al mostrarla e indica que está calculando mientras se ejecuta.
Si se agota su plazo, solo falla la vista previa. Usa `/evidence` para el
recuento comprometido por los decodificadores y `/graph` para la cobertura
indexada y los extremos temporales exactos.

En un caso sin sellar creado con v0.8.2, ejecuta
`irmind case reindex <CASE_ID> --source-root <ROOT>` con la estructura
original de la carpeta y el directorio de datos correspondiente. El comando
verifica la cadena firmada, los hashes de los originales y los Parquet
firmados antes de escribir un lote de consolidación. Conserva los originales
y los Parquet padre ya firmados. Cada reemplazo activo incluye el hash,
esquema, partición, vínculos de fuentes y mapeos y recuento de filas de
`ParquetArtifactV3`, junto con un recibo `ParquetLayoutV1` que enlaza los
padres exactos. Ejecuta `irmind verify-graph <CASE_ID> --source-root <ROOT>`
para reconstruir y cotejar los artefactos firmados, incluida la consolidación.

Ejecuta `irmind ingest <CASE_ID> <ROOT>` sobre la misma carpeta para
reanudar la ingesta. El progreso de carpeta muestra los ficheros y bytes
comprometidos, la velocidad y la estimación para las fuentes planificadas.
El inventario firmado identifica las fuentes
comprometidas e IRMind verifica sus originales antes de saltarlas. Deja
espacio para los ficheros existentes y el nuevo índice. Si cambia un original
o un artefacto firmado, recupera los bytes verificados antes de consolidar.
Un caso sellado es de solo lectura y puedes cotejar su prueba firmada con
la raíz original.

Una consulta que agota su plazo de escaneo deja el caso abierto. Las opciones
de inicio `--timeline-scan-seconds`, `--search-scan-seconds`,
`--graph-scan-seconds` y `--record-scan-seconds` fijan el plazo de los
escaneos Parquet locales correspondientes. Por defecto, la cronología, el
grafo y los registros indexados usan 20 segundos, y la búsqueda 30. Todas
admiten de 1 a 30 segundos. La verificación de custodia y la reproducción de un
original tienen controles propios. Se mantienen los límites de filas, ficheros
y memoria.

## Testigo local de la cabeza del caso

En la primera verificación completa en esta instalación, IRMind registra la
cabeza firmada en un testigo local autenticado con una clave dedicada del
keystore. Un caso existente se abre como de costumbre y el aviso de primera
observación explica cuándo empieza esta protección. El testigo se conserva
fuera del caso y de su exportación.

Si solo el caso pierde entradas firmadas válidas después de esa observación,
al reabrirlo se indica que hay que reconciliar la cabeza. Conserva el caso y
su testigo mientras recuperas el sufijo esperado. Si el keystore no está
disponible, la verificación de la cadena y del sello sigue indicando lo que
demuestran sus claves de confianza. Recupera el acceso al keystore antes de
escribir. Un caso que se traslada sin su testigo establece una nueva primera
observación en la instalación de destino.

Para cambiar el backend de secretos, selecciona **Migrate secrets backend**
en `/settings keystore` y reinicia. Cierra antes las demás sesiones de
IRMind. IRMind conserva el keystore original y verifica los testigos
locales en el destino antes de seleccionarlo. Si se interrumpe la
transferencia, vuelve a abrir con el backend original y reintenta.

Cierra las demás sesiones de IRMind antes de ejecutar
`irmind case rotate-witness-key`. Si la rotación se interrumpe, repite el
comando para completarla. La verificación sigue disponible mientras
la rotación está pendiente. Las escrituras esperan a que termine.

Una copia antigua coherente del caso y su testigo puede superar la
verificación. Sella el caso terminado y conserva una exportación verificada
de forma independiente en otro almacenamiento para mayor protección.

## Consultar la evidencia de un caso

Ejecuta `/evidence` o pregunta «¿Qué hemos ingerido?» para ver la lista firmada
de fuentes, los intentos fallidos registrados y cuántos registros comprometieron
los decodificadores. Usa `/graph` para ver la cobertura del índice y su intervalo
temporal. IRMind responde en local. El resumen tiene un plazo de 25 segundos
para verificar la custodia y contar los registros. Si se agota, el caso sigue
abierto y puedes repetir `/evidence`. `/evidence <hash>` abre una copia de
evidencia guardada.

Cuando IRMind responde sobre la evidencia, comprueba el SHA-256 completo de la
fuente y el índice del registro, que empieza en cero, en
`[source-sha256#record-index]`. Si no hay un registro que respalde una afirmación,
la respuesta debe indicar qué queda sin verificar. `raw_records` usa por defecto
los campos indexados. Si se pide un original local sin autorización para esa
sesión, muestra la vista indexada y la identifica como tal. Usa `/verify <raíz>`
para autorizar los originales verificados durante la sesión.

ContentGuard identifica una redacción por campo, regla e intervalo de bytes
UTF-8. Para consultar un campo indexado completo antes de la redacción en la
consola local del analista, ejecuta
`irmind raw-records <id-del-caso> <hash> <índice> --analyst-field Event.EventData.TaskContent`.
IRMind verifica la cita y muestra el valor como texto escapado para ese comando
explícito. Si el campo no está disponible en el índice, verifica el original
en su raíz autorizada y consúltalo en local.

El índice debe identificar una fila dentro del recuento firmado de la fuente
autenticada. Ambas vistas y las consultas delegadas usan ese límite. Reproducir
un original grande puede superar el plazo de 10 segundos. En ese caso, usa
la vista indexada para consultar la misma cita.

## Verificar los originales guardados fuera del caso

Usa `/verify <raíz>` dentro del caso o `irmind verify <id-del-caso> --source-root <raíz>`.
Selecciona la raíz de la ingesta y conserva las rutas relativas y las fechas de
modificación de los ficheros. IRMind verifica la cadena de custodia firmada y
compara los originales con sus manifiestos firmados. Revisa los recuentos de
ficheros comprobados, ausentes y cambiados. Para una comprobación independiente
de un paquete portátil, usa `irmind verify-export <paquete> --expected-key <huella-del-analista>`.

Una exportación estándar contiene los manifiestos de fuente firmados, que
comprometen el hash y el tamaño de cada original. Para cotejar los bytes de un
original conservado fuera del paquete, guárdalo por separado y verifícalo contra
el caso. Para incluir los bytes originales en el paquete, sella el caso y usa
`irmind export <id-del-caso> <paquete> --include-originals --source-root <raíz>`.
El comando equivalente en la TUI es `/export --with-originals <raíz>`.

### Citas de agregados de CloudTrail en V12

El caso local verifica el agregado y el vínculo del seudónimo con el
keystore. El informe firmado y la verificación independiente de V12 marcan
las citas de agregados como **verificable solo en el caso local**. V12 sigue
verificando las citas de filas concretas. El recálculo independiente de
agregados desde el export se sigue en [#539](https://github.com/ns2switch/irmind/issues/539).

## Casos y exportaciones de una versión anterior

Los casos nuevos usan el formato 11, que admite los campos de Windows de
`irmind-common-event-v2` junto a los eventos V1. IRMind sigue abriendo y
verificando los formatos 8 y 9. Si se ingieren eventos de Windows en uno de
esos casos, se aplican las reglas actuales y se omiten los campos exclusivos
de V2. Para consultarlos, hay que ingerir los originales en un caso nuevo.
La cabecera firmada identifica el formato del caso y el contenedor de
exportación sigue siendo V12. IRMind v0.8.13 rechaza los casos y las
exportaciones de formato 11.

A partir de v0.8.13, los casos nuevos usaban el formato de caso 9. IRMind
v0.8.13 abre y verifica casos en formato 8. Para esos casos, recalcula los
agregados de CloudTrail a petición del analista y registra la operación sin
reescribir la evidencia firmada. IRMind v0.8.12 rechaza los casos en formato 9.
El contenedor de exportación sigue siendo V12. Para un caso anterior al
formato 8, verifica los originales con la versión que creó el caso e
ingiérelos en un caso nuevo para trabajar con la versión actual.

## Ejecutar un análisis Sigma firmado

Usa `/sigma inspect <directorio>` para revisar un pack local. Con
`/sigma import --license <id> <directorio>`, confirma el hash del manifiesto
mostrado para firmar la admisión. Si una ejecución usa el pack, la exportación
V12 del caso incluye las reglas exactas admitidas.

Ejecuta `/sigma run <SHA-256 del pack> <inicio UTC> <fin UTC>` desde un caso
abierto. La tabla de v0.7 cubre los canales revisados de Windows EVTX Security,
Sysmon y PowerShell, la autenticación de Linux, auditd y ECS mapeado, AWS CloudTrail
y los eventos DNS, HTTP y de conexión de Zeek y Suricata. También cubre los inicios
de sesión y la auditoría de Entra ID, Azure Activity, Microsoft 365, Okta, la
auditoría de GCP y Kubernetes y las clases revisadas de procesos y eventos
relacionados de Defender, CrowdStrike FDR y eslogger. La [guía de Sigma](sigma.md) detalla los campos por fuente. La cobertura depende del
logsource, los campos y la versión exacta del mapeo. IRMind informa de las reglas
omitidas, las ejecuciones parciales y cuántas filas por fuente tienen campos
exactos no disponibles. Una fila es indeterminada para una regla cuando falta
un campo exacto que necesita. Esto puede indicar manipulación de la fuente.
Revisa el original íntegro. El informe explica la limitación y cita la
ejecución firmada. Cada coincidencia propone un hallazgo sin confirmar vinculado a una fila de evidencia. Revísalo y usa
`/confirm <id del hallazgo>` antes de publicar el informe.

## Publicar un informe firmado

En un caso abierto, usa `/report preview en` o `/report preview es`. El informe
incluye solo hallazgos que hayas confirmado y que apunten a una fila exacta de
evidencia. Consulta la sección de cobertura para ver la disponibilidad de las
fuentes, los huecos de las skills y las consultas que alcanzaron su límite.

Usa `/report save md en` o `/report save pdf es` para firmar y conservar
el documento en el caso. El comando muestra su SHA-256. Tras sellar el caso, la
exportación V12 incluye sus informes publicados. `/verify` comprueba la firma,
las filas de origen, la cobertura y los bytes del documento. Para publicar otra
revisión, usa un caso abierto.

## Borrar un caso no sellado

Para borrar un caso de v0.7.x, sigue la [guía de versiones anteriores](previous-versions.md#borrar-un-caso-de-07x).

Desde un caso abierto, ejecuta `/case delete`. Desde `/home`, selecciona un caso
con las flechas y ejecuta `/case delete`, o utiliza `/case delete <título o ID>`.
El pie de la lista muestra esta opción. Un caso sellado no se puede borrar. Si
está abierto u ocupado en otro proceso, primero hay que cerrarlo allí.

La pantalla muestra título, fecha de creación, fuentes, entradas e inventario de
almacenamiento. Escribe el **título o ID exacto**, añade un motivo opcional y elige
**Sign and delete**, seguido de Enter. Tab y Shift+Tab recorren campos y opciones;
Esc cancela antes de firmar. Ninguna herramienta del modelo o de un subagente
puede ejecutar esta operación.

IRMind verifica el caso, firma una lápida global del analista y la guarda junto
con una intención durable antes de eliminar contenido. Si falla la firma, no
borra nada. Una vez guardada la intención, el caso desaparece de las listas
normales. Si se interrumpe la limpieza, al arrancar se autentica el registro global
y se reanuda. `/cases deleted` muestra las limpiezas pendientes; Enter reintenta.

Se eliminan los ficheros privados y los registros del caso, incluidos spools,
originales copiados, pruebas, snapshots de skills y ramas de subagentes. Los blobs
compartidos se conservan mientras otro caso los referencie. Se mantienen los
originales externos, otros casos, skills instaladas, configuración y registro
global firmado. Los ficheros de bloqueo permanecen como objetos de coordinación.

## Auditar casos borrados

`/cases deleted` muestra solo lápidas autenticadas: identificador, título, creación
y borrado, último hash de la cadena anterior, recuentos, medidas de almacenamiento
y motivo opcional. No permite recuperar la evidencia. Cada lápida se firma antes
de limpiar y permanece en el registro global.

El inventario distingue bytes de ficheros privados, blobs compartidos y contenido
lógico de la base de datos. **No** garantiza espacio físico liberado: pueden
sobrevivir blobs compartidos y SQLite puede conservar páginas asignadas.

## No es borrado seguro

El borrado es lógico. SSD, snapshots, copias de seguridad y sistemas de ficheros
modernos pueden conservar contenido anterior. Utiliza cifrado completo de disco y
una política de retención adecuada; borrar no garantiza la eliminación física.

Consulta [configuración](configuration.md) para la barra de estado y presupuestos.

### Ingesta de carpetas

La ingesta de carpetas confirma las fuentes reconocidas antes de preguntar
por las pendientes. En la cola puedes elegir un parser disponible, pulsar
Ctrl+S para omitir el fichero actual, Ctrl+O para omitir toda la cola o Ctrl+N
para pasar al siguiente. La CLI registra como omitido cada fichero pendiente
y continúa. Para reintentarlo, usa
`irmind ingest <id-del-caso> <fichero> --parser <id-del-parser>`.

Los acompañantes de sumas y firmas y los logs de recolectores reconocidos
permanecen en disco. Una declaración coincidente en `.sha256` o `SHA256SUMS`
registra que la suma concuerda con los bytes originales. Las sumas no
autorizan la ingesta ni el acceso fuera de la carpeta. Las discrepancias se
destacan en el resumen y en `/verify`. La auditoría firmada conserva cada
disposición y cada resultado de integridad.

## Reconstrucción de casos antiguos

`verify-graph --source-root` reconstruye las proyecciones Parquet firmadas y
las compara byte a byte. Necesita el decodificador y los mappings exactos
registrados en el caso. Si falta una implementación, el CLI informa de un
problema de compatibilidad con el código de salida 4. Usa la versión de
IRMind que creó el caso con su helper de EVTX correspondiente. Este aviso
no indica una alteración de la evidencia. Puedes seguir consultando las
proyecciones firmadas, comprobar la cadena y los originales con
`verify --source-root` y verificar un export existente con `verify-export`.
Las discrepancias de integridad se notifican por separado.


En casos con índice de claves nativas, `verify --source-root` completo también intenta recalcular el índice a partir de los originales. Si el decodificador o el mapping registrado no está disponible, el comando verifica los originales y los hashes de los artefactos firmados. Indica que para recalcular el índice hace falta la versión de IRMind que creó el caso y su decodificador correspondiente. Usa `--json` para obtener el mismo estado en una salida estructurada.