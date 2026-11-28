Traducción de docs/subagents.md en el commit 2b0159e078ba73acebb72331203016aa2026eec2; si hay diferencias, prevalece la versión en inglés.

[English](../subagents.md)

Los subagentes dividen una investigación en tareas acotadas. Usan el modelo que
ya ha elegido el analista; no activan proveedores automáticamente. Un saludo o
una pregunta sencilla no necesita delegación.

## Revisar un plan

Pide al agente que investigue el caso o que reparta una investigación concreta
entre las fuentes pertinentes. Antes de empezar, IRMind muestra las tareas, sus
tipos incluidos, los nombres firmados de fuentes con hashes abreviados y los
tokens y llamadas reservados. Los conjuntos grandes muestran su tamaño y las
primeras dieciséis fuentes.

Si el plan reserva **más del 25 %** del presupuesto restante del caso en tokens,
llamadas, bytes facturados de escaneo, filas retenidas o bytes retenidos, exige
**Start** con firma del analista. Elige Start o Cancel con flechas y Enter,
o escribe el número y pulsa Enter. Esc cancela. Por debajo o exactamente en el
umbral, empieza después de mostrar la vista previa. En `/settings preferences`,
activa **Confirm all subagent plans** para exigir Start en todos los planes. La
preferencia queda firmada y solo el analista puede cambiarla.

Hay seis tipos incluidos: triaje, nube, endpoint, red, Kubernetes e inteligencia
de amenazas. Cada uno tiene un catálogo fijo de herramientas y skills. Esta
versión no incluye tipos comunitarios ni límites de presupuesto en dinero.

## Seguir y cancelar tareas

`/subagents` muestra el estado, actividad, consumo y cobertura de las tareas.
Las flechas seleccionan una tarea, Enter abre sus detalles y Esc vuelve a la
conversación. `/subagents cancel <task>` cancela una tarea usando un identificador
único del panel, de al menos ocho caracteres. `/pause` cancela la investigación
y sus hijos. Se conservan el trabajo terminado y el consumo incurrido.

El motor interactivo ejecuta hasta dos peticiones de modelo hijas en paralelo.
Mientras una espera aprobación, sus hermanas pueden continuar. Resuelve su
tarjeta o usa `/approve`, `/deny` o `/edit`; la decisión regresa a la tarea activa.
Una solicitud de una tarea terminada se puede denegar, pero no ejecuta nada en
el padre. Los hijos no aprueban solicitudes, cambian ajustes, amplían presupuestos
ni crean otros subagentes. Solo el analista confirma hallazgos.

## Fuentes, presupuestos y resultados parciales

Cada tarea recibe un subconjunto congelado de fuentes firmadas y, cuando se
asigna expresamente, un alcance remoto más estrecho. No puede consultar las
fuentes de sus hermanas ni recurrir a una consulta sin restricciones. Una fuente
adquirida queda disponible para su tarea tras firmar el decodificador, mapeo,
artefactos y recibo atribuido. Descargar objetos exige un listado previo de esa
misma tarea, versión o ETag fijado, reserva de bytes y la aprobación de
transferencia que exija la política. Usa el spool privado del caso, con borrado
automático. Esta versión no permite consultas SIEM de instancia en los hijos.

El tipo, las skills del padre y del hijo, el caso y la política de la organización
restringen las herramientas efectivas. La inteligencia externa exige un indicador
observado en un original verificado asignado y la aprobación firmada de salida
de datos. Skills y resultados siguen pasando por el guard y siendo UNTRUSTED,
aunque estén firmados.

`/budget` muestra la asignación compartida del caso. Los tokens, llamadas y bytes
de nube consumen esa asignación y los límites propios; las rondas consumen también
el límite del turno padre. El uso desconocido del proveedor queda reservado.
El coste es una estimación cuando hay consumo y precios, o figura no disponible.

Muestreo, expansión, plazos, límites de resultados y falta de cobertura producen
resultados parciales explícitos. También los adaptadores remotos que no acreditan
completitud. Un fallo nunca da paso a una lectura más amplia. El agente principal
recibe un resumen filtrado con las carencias, sin poder quitar la marca parcial.

## Consultar una fuente de nube adoptada

Una tarea de nube puede consultar fuentes adoptadas de Athena, BigQuery o Azure
Log Analytics si las tiene asignadas y la política del caso y sus skills activas
lo permiten. La vista previa indica las fuentes y las reservas de escaneo y
retención. La asignación del caso debe estar habilitada antes de delegar.

Usa `/source-query pending` durante la investigación para ver qué consultas
delegadas esperan revisión. Abre el plan con `/source-query show <plan-id>` para
ver los parámetros, límites y la consulta traducida. Firma ese plan con
`/source-query approve <plan-id>`. La tarea titular comprueba su asignación
antes de enviarlo mientras sigue activa. Cancela la tarea si la consulta no
debe ejecutarse. Al recuperar un plan interrumpido se conserva el historial
firmado y las consultas pendientes permanecen sin enviar.

Las filas capturadas se investigan en local después de firmar la captura y el
checkpoint de admisión del hijo. Si la captura alcanzó el límite de filas,
acota el intervalo o los filtros.

## Verificación y exportación

Cada hijo firma una rama con la clave Agent. El caso registra checkpoints acotados
y fusiona resultados en orden determinista de tareas. `/verify`, `/seal` y
`/export` autentican ramas, aprobaciones, reservas y resultados terminales. Export
V12 incluye las ramas y pruebas de catálogo necesarias para verificar sin conexión.
Una cancelación normal termina y une el trabajo activo. Un cierre brusco puede
dejar un plan y sus reservas abiertos. Reabrir autentica el trabajo conservado;
no cierra el plan automáticamente ni repite efectos remotos. Usa
`/subagents recover` tras un cierre brusco: un bloqueo exclusivo impide
interferir con vistas previas o hijos activos en otras sesiones. No se fuerza.
Se conservan el trabajo completado y el consumo incierto sin repetir llamadas.

La versión 0.8 usa el marcador de caso 8 y exporta en V12. Los casos creados
con v0.8.0-alpha.1 usan el marcador 7 y exportan en V11 y requieren ese binario. Conserva el ejecutable creador
para casos anteriores o reingiere originales verificados en un caso nuevo; abrir
no migra. Consulta [configuración](configuration.md), el
[contrato de formato](subagents-format-contract.md) y la
[política de versiones](cases.md#casos-y-exportaciones-de-una-versión-anterior).

## Recuperar un plan interrumpido

Detén el turno actual con `/pause` y espera a que termine. Ejecuta
`/subagents recover`, revisa la explicación y elige Confirm; Cancel está
seleccionado al principio y Esc no cambia nada. Las vistas previas y los hijos
activos de otra sesión impiden recuperar el plan: termínalos o cancélalos allí
y reintenta. No existe una opción para forzar el bloqueo.

El motor mantiene un bloqueo exclusivo del sistema operativo durante toda la
recuperación. Conserva los resultados y el consumo incierto, sin repetir llamadas
al modelo ni efectos de herramientas. No reanuda hijos ni aprueba solicitudes.
Ejecuta `/verify` después; una segunda recuperación devuelve cero planes.
Los casos sellados siguen siendo de solo lectura.
