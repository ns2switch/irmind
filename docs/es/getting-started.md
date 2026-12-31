Traducción de docs/getting-started.md en el commit 050c01156cc3c45f5229306b88051eb22ed68348; si hay diferencias, prevalece la versión en inglés.

# Primeros pasos

Esta guía es para analistas que evalúan IRMind con datos sintéticos. Explica cómo instalarlo y abrir un primer caso local. Lee el [modelo de seguridad](security-model.md) antes de conectar un servicio real.

> IRMind está en desarrollo. No lo uses para incidentes reales ni datos sensibles.

## Instala una release verificada

Empieza por la [guía de plataformas](platforms.md): descarga el instalador, verifica su lista de checksums firmada y la identidad del editor y ejecuta el script guardado. Hay binarios para Linux x86_64/aarch64, macOS Apple Silicon y Windows x86_64. La firma y notarización nativas de Apple y Authenticode en Windows siguen pendientes; sí hay firmas Sigstore y attestations.

Después ejecuta `irmind demo` antes de configurar un modelo. Compilar es opcional para contribuir: `cargo build --release --locked -p irmind` con Rust 1.97.1. Conserva el ejecutable que creó cada caso.

## Pruébalo en cinco minutos

Ejecuta primero `irmind demo` o escribe `/demo` en el inicio. No necesitas configuración, clave de API, passphrase, cuenta ni red. IRMind crea un caso temporal aislado, claves de firma efímeras y el episodio sintético de HuntEval incluido. Siempre usa un modelo guionizado sin conexión, sin consultar proveedores locales ni remotos.

La presentación teclea y ejecuta los comandos reales. Un panel grande, a todo el ancho, explica cada resultado y destaca la investigación que ocurre encima. Diez escenas cubren la alerta de AWS, el caso firmado, la confianza del parser, timeline/búsqueda/vecinos locales, una investigación en streaming, la aprobación por política, hallazgos confirmados, `/demo check`, y verificación, sellado y exportación. Las respuestas esperadas solo se cargan para la comparación local; nunca son evidencia ni contexto del modelo.

La reproducción empieza automáticamente. El tiempo de lectura depende de la narración, con un mínimo de seis segundos por escena a velocidad normal. **Enter** avanza, **Retroceso** revisa una escena sin repetir acciones firmadas ya completadas, **Espacio** pausa o reanuda y **Esc** sale. Ctrl+C también cancela y sale de la demo. La demo admite **80 × 24 celdas**; se recomiendan **100 × 40**. Las ventanas más pequeñas muestran un aviso. En tamaños compactos se ocultan los paneles secundarios; **PgUp/PgDn** desplaza la narración y pausa la reproducción, manteniendo visibles los controles. Si falla una tarea, se pausa con una explicación; Enter reintenta. Los casos normales conservan sus teclas y el soporte de terminales más pequeños.

Solo esta demo firma automáticamente la consulta externa simulada y las confirmaciones de custodia con su clave temporal. En un caso real, el analista revisa y firma esas acciones. Al terminar puedes explorar el caso sellado en la interfaz normal, ver cómo crear uno real o salir. La salida borra los datos temporales y restaura el terminal. Empieza una sesión real con `irmind`, después `/new`, `/ingest` y `/settings`.

![Introducción con el panel de narración a todo el ancho bajo el caso sintético real.](../ux/demo-guide/welcome.png)

![La ingesta real muestra parser-json y una confianza de detección del 90 por ciento.](../ux/demo-guide/evidence.png)

![Las consultas de evidencia se ejecutan en local, sin modelo ni red.](../ux/demo-guide/explore.png)

![La narración explica el enriquecimiento detenido y su aprobación firmada temporal.](../ux/demo-guide/approval.png)

![La presentación muestra la verificación de custodia y la confirmación exacta del sello.](../ux/demo-guide/custody.png)

## Primer arranque

Al ejecutar `irmind` sin subcomando se abre la TUI. El asistente explica por qué se firman los casos y permite elegir `os` o `file` por separado para la firma y los secretos. Usa las flechas y Enter para elegir cada backend; las opciones no disponibles aparecen atenuadas con el motivo y no se pueden seleccionar. Ambos se compilan por defecto; IRMind nunca cambia de backend en silencio. Preselecciona `file` si no hay llavero del sistema. Pide dos veces la passphrase en campos enmascarados dentro de la TUI, comprueba su longitud y funciona por SSH sin sesión gráfica. Esc retrocede y Ctrl+C pide confirmación para salir. En el primer uso se crea la clave del analista y se muestra su huella pública. Guárdala fuera del equipo por un canal de confianza.

Si falla el desbloqueo, el asistente muestra el motivo y permite reintentar o elegir otro backend. Una passphrase errónea no cierra la TUI. Los errores inesperados apuntan a `diagnostics.log` en el directorio de datos. La selección queda en `keystore.toml`. Escribe `/settings keystore` para ver los backends y la huella, gestionar credenciales, cambiar la passphrase o migrar. La entrada de secretos permanece enmascarada dentro de la TUI. Tras sustituir una credencial, los conectores activos conservan el valor anterior; escribe `/restart` para reiniciar la sesión.

La compilación normal incluye todos los módulos de producto actuales y ambos llaveros, pero no habilita ningún LLM ni conector. El paso opcional «Modelo de IA» del primer arranque, o `/settings model` después, ofrece Ollama, LM Studio y vLLM locales, además de los proveedores remotos documentados en [configuración](configuration.md). Ollama comprueba `http://127.0.0.1:11434`; si no responde, arráncalo con `ollama serve` y reintenta. Para un proveedor remoto, indica la URL y la clave enmascarada. Se pide permiso antes de consultar su lista de modelos o probarlo con texto sintético; habilitarlo para datos del caso requiere otra confirmación firmada. Escribe `/settings connectors` para ver los módulos, usa flechas para seleccionarlos y Tab y Enter para editar sus campos públicos. `/settings keystore` gestiona las credenciales. La sesión se recarga tras aprobar un cambio.

![Pantalla de Ajustes con las secciones Modelo, Conectores, Llavero y Preferencias](../assets/settings.png)

![Diálogo de modelo con proveedores seleccionables y la opción de configurarlo más tarde](../assets/model.png)

Después del primer uso, IRMind suele reabrir el último caso abierto tras verificar su cadena de custodia. Si está sellado, se ha eliminado o no supera la verificación, aparece el inicio; un fallo de verificación muestra además un aviso. Usa `/home` para ver todos los casos o `/settings preferences` para desactivar la reanudación. En el inicio, escribe texto normal en la entrada inferior para filtrar títulos, o usa `/cases all|open|sealed|inconsistent` para filtrar por estado. ↑/↓ selecciona un caso y Enter lo abre.

![Último caso reabierto tras verificar su cadena, con aviso de reanudación y campo de conversación](../assets/resumed.png)

`/new` empieza con título obligatorio y una lista de severidades (media preseleccionada). Enter crea un caso local. Tab lleva al paso opcional de alcance remoto: fuentes, cuentas, proyectos, hosts, prefijos de objetos y límites UTC tienen campos visibles y validación en línea. No se puede crear un alcance por encima del techo de la política. `/settings connectors` agrupa los nombres legibles por tipo; el detalle muestra el ID técnico, los parámetros públicos editables, las credenciales que faltan y la feature de un módulo no compilado. `/settings model`, `/settings connectors` y `/settings keystore` abren diálogos centrados; Esc vuelve a Ajustes.

![Formulario de caso nuevo con título, severidad y alcance remoto opcional](../assets/new.png)

![Vista de módulos agrupados con nombres legibles, estado, parámetros y credenciales](../assets/modules.png)

![Ajustes del llavero con backends de firma y secretos y presencia de credenciales sin mostrar valores](../assets/keystore.png)

![Preferencias de reanudación del caso, ratón, pistas de contexto y tema](../assets/preferences.png)

La demo sin conexión muestra dos módulos ilustrativos; la compilación normal incluye todos los módulos de producto actuales.

![Pantalla de inicio con casos recientes y un único campo para filtrar títulos o escribir comandos](../assets/home.png)

Si `config.toml` requiere recuperación, la TUI ofrece restaurarlo o revisar los cambios campo a campo antes de abrir casos. Los flags y variables de entorno que cambian los destinos se muestran y requieren confirmación; rechazarlos mantiene los ajustes guardados.

## Primer caso sintético

1. Escribe `/settings model` para elegir y probar un proveedor en la TUI, o posponlo para trabajar solo con evidencia local. Consulta [configuración](configuration.md) para conocer los proveedores.
2. Escribe `/new`, introduce un título como «Alerta de CloudTrail de prueba» y elige una severidad. Enter crea un caso local firmado; el alcance remoto es opcional.
3. Escribe `/ingest` y selecciona [el archivo sintético de CloudTrail](../../examples/cloudtrail-alert.json). IRMind calcula su hash en la ubicación original y crea un índice Parquet. Solo copia el original si usas expresamente `/ingest --copy-original <ruta>`.
4. Pregunta «¿Qué sugiere el evento AssumeRole sintético?» y pulsa Enter. La respuesta aparece de forma incremental. Usa `/timeline` o `/graph` para examinar los eventos y `/search <palabras>` para buscar registros.
5. Revisa las llamadas propuestas en la conversación. Una consulta externa exige una aprobación firmada con opciones numeradas; usa las flechas y Enter. Escribe `/` para ver sugerencias o pulsa Ctrl+K para abrir la paleta. Si se alcanza un límite, revisa el resumen y usa `/continue`.
6. Ejecuta `/verify <directorio-origen>` para comprobar los bytes originales, revisa `/report` y usa `/seal` y `/export` después de comprobar el hash del caso y la huella de la clave de firma que se muestran.

Puedes verificar el paquete en otro equipo con `irmind verify-export <PACKAGE> --expected-key <FINGERPRINT>`. Consulta la [referencia de la CLI](../development/cli.md) para automatización.

## Casos de captura

Usa un caso de captura para conservar los totales de red calculados sobre toda la captura al importar. Créalo con `irmind case new --capture "Captura de red" --scope "local only"` o activa los totales con F4 en el formulario de caso nuevo. Importa PCAP o PCAPNG con `irmind ingest <id-del-caso> captura.pcap`. El mismo caso puede contener evidencia de Windows, Linux y CloudTrail.

Los casos de captura se crean solo con ámbito local y usan el formato de caso 13. IRMind v0.8.15 no puede verificarlos ni verificar sus exportaciones. Un caso estándar puede importar una captura con un aviso y una lectura acotada de paquetes, que puede dar resúmenes de red parciales. Un caso existente no se puede convertir. Para obtener los totales, crea un caso de captura local e importa allí los originales.

## Navegar por el caso

La conversación ocupa el espacio principal. La tarjeta inicial muestra el caso, el modelo y el llavero. Las propuestas, aprobaciones, resultados y hallazgos aparecen en orden. Los resultados largos empiezan plegados con un resumen. `/sidebar` muestra u oculta los paneles. Tab mueve el foco desde la entrada a la conversación y por los paneles visibles; Esc vuelve. `Ctrl+O` despliega un resultado seleccionado. En una aprobación, usa ↑/↓ y Enter, o escribe 1/2/3 y después Enter para aprobar, denegar con motivo o editar argumentos.

Las consultas del grafo y las búsquedas locales también aparecen como tarjetas de resultado. Selecciona la tarjeta y pulsa Enter o `Ctrl+O` para desplegarla, y desplázate por la conversación.

En casos Parquet grandes, añade `--from=<UTC> --to=<UTC>`, `--account=<ID>` o `--project=<ID>`, y `--region=<NOMBRE>` a `/search`, `/entity`, `/neighbors`, `/entity-timeline` o `/path`. Por ejemplo, `/search AssumeRole --from=2026-10-28T12:00:00Z --to=2026-10-28T13:00:00Z --account=123456789012 --region=eu-west-1` lee solo las particiones y horas coincidentes. Los dos límites UTC deben ir juntos y el filtro debe quedar dentro del alcance del caso. La tarjeta de vecinos indica cuándo su muestra de 4.096 registros es parcial.

Con un SIEM configurado, `/siem-alert` obtiene una alerta dentro del alcance por su ID. El resultado aparece como una tarjeta protegida y plegable en la conversación. `/help` muestra el orden de los argumentos.

![Conversación de un caso sintético de CloudTrail con la pregunta y una respuesta incremental del modelo](../assets/conversation.png)

PgUp/PgDn desplazan la vista enfocada. El texto nuevo del modelo sigue el final solo si ya estás allí. ↑/↓ recuperan entradas anteriores cuando el campo está vacío. `/help` lista todos los comandos y las teclas reservadas; `/help <comando>` añade un ejemplo y comandos relacionados. Los caracteres imprimibles siempre se escriben en el campo; ninguna letra ejecuta un atajo. La rueda del ratón funciona por defecto. Para seleccionar texto con el terminal, pon `mouse_capture = false` en la [configuración](configuration.md) y acepta el cambio desde la TUI. Las pistas de contexto están activadas por defecto y se pueden desactivar en `/settings preferences`.

![Menú de comandos con nombres y descripciones sobre la entrada del caso](../assets/command-menu.png)

Una consulta externa espera la aprobación firmada del analista. La tarjeta muestra los argumentos exactos y el fragmento de evidencia sintética del que procede el valor no confiable.

![Tarjeta de aprobación numerada para VirusTotal con argumentos exactos y el fragmento de evidencia no confiable](../assets/approval-card.png)

## Siguientes pasos

Consulta [configuración](configuration.md) para el alcance, la política, los backends y los nombres de credenciales. Consulta [módulos](modules.md) para los permisos y límites de los conectores y [plataformas](platforms.md) para el uso por SSH. La TUI es el flujo principal; los subcomandos sirven para automatizar tareas.

Usa **Ctrl+O** o `/expand` para plegar o desplegar la tarjeta seleccionada mientras escribes. Si no hay una tarjeta plegable seleccionada, IRMind usa la última. Conserva tu borrador y funciona desde la caja de texto y el panel lateral. Consulta [las teclas del terminal](platforms.md#desplegar-tarjetas-y-mapas-de-teclas-del-terminal).

## Métodos forenses

Abre `/skills` para inspeccionar los 15 métodos incluidos de nube, Windows, Linux y red, instalar una carpeta local revisada o firmar un cambio de activación. En un caso, escribe `/windows-triage`, `/linux-triage` o `/aws-credential-compromise` y añade tu pregunta. El agente también puede elegir un método por su descripción. La carga es progresiva y siempre no confiable; la política y las aprobaciones no cambian. La [guía de skills](skills.md) explica los límites y los recibos firmados en la exportación V8.

## Investigar con subagentes

Una pregunta amplia puede producir un plan visible de tareas paralelas acotadas.
Revisa fuentes y presupuesto antes de Start. `/subagents` muestra actividad y
cobertura; `/subagents cancel <task>` cancela una tarea y `/pause` la investigación.
Más del 25 % de los tokens o llamadas restantes exige tu firma. La
[guía de subagentes](subagents.md) explica las preferencias de confirmación, los
límites compartidos y la exportación de ramas firmadas.

## Ayuda e inspección de métodos

`/help` abre una vista desplazable; PgUp/PgDn desplaza y Esc vuelve. `/skills` lista métodos sin modelo. `/subagents` muestra trabajo delegado o un estado vacío explícito. El fixture de configuración sintético se limita a tres módulos ilustrativos; el producto incluye todos por defecto.

![Ayuda desplazable de comandos en la interfaz sintética actual.](../assets/help.png)

![Inspección de métodos forenses incluidos sin configurar un modelo.](../assets/skills.png)
