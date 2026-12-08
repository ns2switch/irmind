# Procesar artefactos de disco de Windows para IRMind

[English](../../development/windows-artifact-workflow.md)

Estado. Flujo propuesto para IRMind v0.8.2, contrastado con los decodificadores
y mapeos publicados y la documentación de las herramientas. Falta ejecutar las
herramientas externas en una estación con las versiones requeridas. Los comandos
usan rutas de ejemplo. IRMind ingiere las exportaciones como evidencia local.
El analista ejecuta las herramientas externas por separado.

## Conservar el original y la derivación

1. Calcula el SHA-256 del original o de cada segmento de imagen. Registra
   nombres, tamaños, orden de segmentos e identificador de adquisición. Conserva
   la adquisición en solo lectura. Si la imagen tiene registros de verificación
   propios, ejecuta también la verificación del lector y conserva el informe.
2. Extrae a otro directorio en una estación de análisis aislada. Para AD1,
   abre la imagen como evidencia en FTK Imager y elige **Export Files** para
   el árbol seleccionado. Para una imagen raw o E01, usa un lector de solo
   lectura y conserva los identificadores de partición, volumen y sistema de
   ficheros. Registra el nombre interno y los metadatos junto con el tamaño y
   SHA-256 de cada fichero extraído. Evita seguir enlaces o abrir ejecutables
   extraídos. Una imagen lógica AD1 abarca los objetos seleccionados. La
   cobertura de todo el disco requiere otra adquisición.
3. Conserva un manifiesto de derivación por cada exportación CSV o JSONL con
   los hashes y rutas internas de las entradas, la versión y hash del binario
   de la herramienta, sus argumentos, el hash del perfil, la zona horaria, el
   código de salida, los avisos, el tamaño y SHA-256 de la salida. Anota los
   elementos que la herramienta no pudo leer. Firma el manifiesto fuera de
   IRMind mediante el procedimiento de custodia de la organización y guárdalo
   con los originales.
4. Ingiere los derivados en el caso y compara el hash de fuente firmado con
   el hash de salida del manifiesto. Una cita de IRMind resuelve una fila de la
   exportación. Para remontarte al original, identifica el artefacto y su
   localizador nativo con la fila y el manifiesto. Por ejemplo, referencia y
   secuencia de un fichero NTFS o proveedor, canal y número de registro de
   EVTX. IRMind autentica los bytes ingeridos. La fidelidad de la herramienta
   externa se comprueba por separado.

[Flujo de evidencia y verificación de FTK Imager](https://www.exterro.com/digital-forensics-software/ftk-imager)
· [Guía de FTK Imager](https://d1kpmuwb7gvu1i.cloudfront.net/Imager/8.2/Exterro%20FTK%20Imager%208.2%20-%20User%20Guide%20.pdf)

## KAPE y EZTools

Usa los Targets de KAPE para preparar una copia de triage de solo lectura si no
hay imagen. Ejecuta los Modules sobre la copia o llama directamente a las
herramientas. Conserva las versiones o hashes exactos de Target, Module y batch
de RECmd. Guarda las transacciones del registro junto con los hives. Separa las
salidas por equipo y herramienta.

```powershell
RECmd.exe -d 'X:\triage\Registry' --bn 'C:\Tools\Reviewed.reb' --csv 'X:\derived\registry'
PECmd.exe -d 'X:\triage\Prefetch' --csv 'X:\derived\prefetch'
MFTECmd.exe -f 'X:\triage\$MFT' --csv 'X:\derived\mft'
LECmd.exe -d 'X:\triage\LNK' --csv 'X:\derived\links'
AmcacheParser.exe -f 'X:\triage\Amcache.hve' --csv 'X:\derived\amcache'
SrumECmd.exe -f 'X:\triage\SRUDB.dat' -r 'X:\triage\Registry\SOFTWARE' --csv 'X:\derived\srum'
EvtxECmd.exe -d 'X:\triage\EventLogs' --csv 'X:\derived\evtx'
```

Comprueba cada salida contra el perfil exacto de cabeceras del decodificador
EZTools publicado. Importa también el EVTX original si necesitas sus mapeos
nativos de eventos. Evita contar el mismo evento dos veces si conservas el EVTX
y el CSV. Las marcas de tiempo CSV sin desplazamiento se interpretan como UTC
por defecto. Comprueba que el programa exportó en UTC antes de usar las fechas.

[Targets y Modules de KAPE](https://github.com/EricZimmerman/KapeFiles)
· [Versiones y documentación de EZTools](https://ericzimmerman.github.io/)
· [Perfiles de cabeceras EZTools en IRMind](https://github.com/ns2switch/irmind/blob/v0.8.2/crates/modules/parser-eztools/src/mapping.rs)

## plaso

Ejecuta plaso sobre el árbol extraído de triage o una imagen compatible de solo
lectura. Anota partición, zona horaria, selección de parsers y avisos de
extracción. Conserva el fichero `.plaso` y el registro de los comandos como
procedencia. Ingiere la exportación JSON Lines.

```sh
log2timeline.py --storage-file triage.plaso triage/
psort.py -o json_line -w triage.jsonl triage.plaso
irmind ingest CASE_ID triage.jsonl
```

La admisión requiere `parser`, `data_type` y `datetime` en RFC 3339 o
`timestamp` Unix en microsegundos. Inspecciona la salida de la versión
instalada. La extensión `.jsonl` no acredita que coincidan los campos.
En imágenes con varios volúmenes, anota la selección de partición o volumen
para poder repetir el análisis.

[Referencia de log2timeline](https://plaso.readthedocs.io/en/latest/sources/user/Using-log2timeline.html)
· [Referencia de psort](https://plaso.readthedocs.io/en/latest/sources/user/Using-psort.html)
· [Detección de plaso en IRMind](https://github.com/ns2switch/irmind/blob/v0.8.2/crates/modules/parser-plaso/src/mapping.rs)

## Cobertura disponible y ampliaciones semánticas propuestas

Los mapeos actuales conservan los campos de origen y un localizador exacto de
fila. Ambos generan eventos comunes sin categorizar. EZTools proyecta algunos
campos de equipo, usuario, proceso, fichero y registro para el grafo. plaso
proyecta `hostname`, `user`, `filename` y `source_short`, y usa `data_type`
como etiqueta de evento. La vista del registro y la búsqueda textual siguen
dando acceso a los campos que carecen de mapeo tipado.

| Prioridad | Familia candidata | Campos y pruebas útiles |
|---|---|---|
| 1 | RECmd, MFTECmd y LECmd, y sus equivalentes en plaso | Conservar hive, clave, valor y última escritura, referencia NTFS y secuencia con tiempos por atributo, y destino, argumentos y directorio de trabajo del acceso directo. Probar con datos sintéticos registros eliminados, diferencias en la semántica temporal y enlaces sin destino disponible. |
| 2 | PECmd y Prefetch en plaso | Proyectar el ejecutable, la ruta de origen, el contador y cada hora de ejecución registrada. Comprobar repetición y orden con registros sintéticos. Distinguir indicios de ejecución de la mera presencia de un fichero. |
| 3 | Amcache y SRUM | Proyectar inventario frente a ejecución, algoritmo y completitud del hash, atribución por aplicación y usuario y bytes por intervalo. Comparar un caso sintético donde difieran los bytes totales de los enviados. Usar inventario y conteos como contexto para atribuir. |
| 4 | EvtxECmd y EVTX en plaso | Proyectar proveedor, canal, ID y número de registro del evento y datos tipados documentados. Comparar una exportación sintética con el EVTX directo correspondiente y deduplicar solo con procedencia verificada. |

Usa pruebas por pregunta que distingan presencia del artefacto, posibilidad de
resolverla con su contenido, proyección semántica y capacidad de recuperar la fila
que sustenta la respuesta. Registra cobertura y motivos de fallo en cada etapa.
Admitir un formato no equivale a contestar una pregunta.

[Mapeos de plaso #197](https://github.com/ns2switch/irmind/issues/197)
· [Mapeos de EZTools #198](https://github.com/ns2switch/irmind/issues/198)
· [Proyecciones de campos publicadas](https://github.com/ns2switch/irmind/blob/v0.8.2/crates/modules/mapping-dfir/src/projection.rs)
