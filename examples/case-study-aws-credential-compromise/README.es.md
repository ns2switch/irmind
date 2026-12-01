# Caso práctico de compromiso de credenciales en AWS

[English](README.md)

El ejercicio usa el binario estable de **IRMind v0.7.5**. Velunara Quays Analytics, el repositorio, los datos de la cuenta, las identidades, los identificadores de claves y los eventos son ficticios. El generador solo escribe archivos locales. No llama a AWS ni crea credenciales. Las IP pertenecen a los rangos TEST-NET de RFC 5737 y la URL del repositorio usa `example.com`. Los dominios de servicio de AWS son parte del esquema de CloudTrail. El intervalo abarca 48 horas, del 26 de noviembre de 2026 a las 08:00 UTC al 28 de noviembre a las 08:00 UTC.

`scenario.json` contiene el aviso ficticio que da inicio al caso y está fuera de la carpeta de evidencia. Documenta la filtración en el repositorio y los permisos que atribuye el ejercicio a la política. CloudTrail registra la actividad posterior y la asociación de la política. En un caso real harían falta fuentes adicionales para verificar la filtración y los permisos efectivos.

## Preparar la evidencia y verificar IRMind

Ejecuta los comandos desde este directorio. `data/` contiene doce entregas CloudTrail `.json.gz`, un digest de integridad ficticio, tres archivos `.sha256` y un hallazgo de GuardDuty. Dos sumas coinciden con los bytes comprimidos y una es deliberadamente incorrecta. El gzip correspondiente sigue siendo válido. El digest sigue la [estructura de objeto y JSON de AWS](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-digest-file-structure.html), sin firma de AWS ni metadatos de objeto S3.

```sh
python3 generate.py --check
python3 generate.py --output /tmp/velunara-evidence
```

El generador usa la biblioteca estándar de Python 3.9 o posterior. Conserva los bytes versionados como referencia si tu versión de zlib produce una representación comprimida diferente.

Descarga la [release estable v0.7.5](https://github.com/ns2switch/irmind/releases/tag/v0.7.5), el binario para tu sistema, su bundle `.sigstore.json`, `SHA256SUMS` y `SHA256SUMS.sigstore.json`. Con cosign **3.1.3 o posterior**, verifica la firma del manifiesto, la suma exacta del binario y su firma. Para Linux x86-64:

```sh
sh verify-release.sh /ruta/a/release irmind-linux-x86_64
chmod +x /ruta/a/release/irmind-linux-x86_64
/ruta/a/release/irmind-linux-x86_64 --version
```

Consulta la [guía de plataformas de v0.7.5](https://github.com/ns2switch/irmind/blob/v0.7.5/docs/platforms.md#verify-a-release-before-installing) para ver los nombres restantes y cómo verificar la procedencia de compilación en GitHub.

## Abrir el caso y ejecutar Sigma sin modelo

En los comandos, `irmind` es el binario verificado. Usa un directorio nuevo para evitar heredar modelos o conectores. Abre la terminal de IRMind una vez, elige archivo cifrado como almacén para ambos usos, configura una frase de paso desechable, guarda por separado la huella pública del analista y pospón la configuración de un modelo. Abre después el caso con el ID que imprima el segundo comando.

```sh
export IRMIND_HOME=/ruta/nueva/velunara-lab
irmind
irmind case new 'Velunara Quays Analytics (fictional lab)' --severity high \
  --scope 'v2;sources=cloudtrail;accounts=111122223333;projects=;hosts=;from=2026-11-26T08:00:00Z;to=2026-11-28T08:00:00Z'
irmind tui CASE_ID
```

```text
/scope
/ingest data
/expand
/evidence
/sigma inspect sigma
/sigma import --license MIT sigma
/sigma run MANIFEST_SHA256 2026-11-26T08:00:00Z 2026-11-28T08:00:00Z
```

Revisa el aviso de importación y firma el manifiesto mostrado por `inspect`. Sustituye `MANIFEST_SHA256` por su SHA-256 completo. `sigma/` es un paquete original del laboratorio con licencia **MIT OR Apache-2.0**, como el proyecto. Para la importación se declara la opción MIT. No incluye reglas de SigmaHQ. La IP y los usuarios son criterios del ejercicio. Revisa las referencias de fila y la cobertura. Busca `ListUsers` con `/search ListUsers` y abre el registro original. La clase revisada de CloudTrail en Sigma v0.7.5 no incluye `ListUsers`. GuardDuty es una fuente de corroboración fuera de la clase CloudTrail del paquete.

Con la release verificada de Linux x86-64, la ingesta informó de 13 fuentes, cuatro omisiones, dos sumas coincidentes y una discrepancia. El paquete propuso 71 coincidencias sin confirmar a partir de 264 eventos de CloudTrail. `/evidence` contó 265 registros, incluido el hallazgo de GuardDuty. Las cifras corresponden a la colección versionada.

## Investigar con un modelo local

Para el recorrido opcional con el asistente, inicia Ollama en loopback, descarga `qwen3:4b` y selecciónalo con `/settings model`. Registra el digest del modelo con `ollama list` o `GET http://127.0.0.1:11434/api/tags` y la versión del servidor con `/api/version`. No hace falta clave de API. Si reabriste el caso, vuelve a autorizar los originales con `/verify` y la ruta de `data/`. Envía una pregunta cada vez.

```text
/aws-credential-compromise Compara la actividad de ci-build desde 192.0.2.18 y 203.0.113.42. Empieza por comprobar la cobertura local. Separa observaciones e hipótesis y cita las fuentes y filas exactas.
¿Quién creó lab-ops-sync, qué política se asoció y qué dice el error original de StopLogging? Cita el hash de la fuente y el índice del registro.
Correlaciona los GetObject de lab-ops-sync con GuardDuty. Explica qué queda por saber sin inferir la recepción ni el alcance completo a partir de una muestra.
```

Despliega los resultados de las herramientas y contrasta las citas con los originales. La política autoriza las lecturas locales cuando están dentro de alcance. La skill no declara herramientas externas y el ejercicio no configura un conector de consultas externo. La firma de admisión de Sigma es una acción separada del analista. Una consulta en origen que necesite consentimiento requeriría configurar su proveedor, su alcance y su firma.

## Confirmar, firmar y verificar

Usa `/confirm FINDING_ID` sobre una propuesta tras comprobar sus filas de respaldo. Puedes dejar las demás pendientes. Revisa las vistas previas del informe y la sección de limitaciones. Los documentos firmados incluyen los hallazgos que estaban confirmados en su punto de partida.

```text
/report preview es
/report save md es
/report save pdf es
/report save md en
/report save pdf en
/verify /ruta/absoluta/a/data
```

Confirma el sello y genera una exportación con los originales. Úsala en una segunda arquitectura con el binario v0.7.5 correspondiente y la huella guardada por separado. El receptor no necesita el almacén de claves del caso.

```sh
irmind seal CASE_ID
irmind export CASE_ID velunara-lab.irmind --include-originals \
  --source-root /ruta/absoluta/a/data
/ruta/al/segundo/irmind verify-export velunara-lab.irmind --expected-key HUELLA_ANALISTA
```

La comparación local de hashes comprueba la coherencia con una declaración ficticia sin firma. Las firmas vinculan las entradas del expediente, la evidencia y los informes. La autenticidad del proveedor y la veracidad del aviso inicial requieren comprobaciones separadas. IRMind v0.7.5 y las consultas en origen son experimentales. El laboratorio sirve para reproducir el recorrido y no valida su uso en incidentes reales.

El ejemplo usa la licencia [MIT](LICENSE-MIT) o [Apache 2.0](LICENSE-APACHE) del proyecto, a tu elección.
