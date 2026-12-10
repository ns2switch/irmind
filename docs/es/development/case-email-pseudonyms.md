# Seudónimos de correo por caso

Estado · propuesta para v0.8.6. Conserva los formatos firmados de caso y exportación.

Usa un seudónimo determinista donde el control actual redactaría un tramo de
correo completo e inequívoco. Conserva campo, regla y ubicación del tramo en
el aviso. La evidencia, su SHA-256 autenticado y su ordinal siguen intactos.
El analista puede leer el original localmente mediante esa coordenada. El
modelo carece de función de búsqueda inversa y de tabla de direcciones.

La primera versión acepta únicamente coincidencias de correo del control
actual que además se validan como un token ASCII completo. Conserva byte a
byte la parte local, donde las mayúsculas pueden distinguir direcciones.
Pasa el dominio DNS ASCII a minúsculas y exige etiquetas válidas. Las partes
locales entre comillas, direcciones Unicode, coincidencias mal formadas,
valores demasiado grandes o límites ambiguos conservan el enmascaramiento
opaco o el bloqueo de la presentación. El texto adyacente conserva su forma.
Siguen activos los controles de instrucciones, secretos, caracteres de
control y composición. Si un tramo coincide con un secreto o una instrucción,
prevalece el resultado más estricto. Criba antes y después del reemplazo. El
seudónimo permanece dentro del bloque no fiable delimitado con nonce.

## Derivación y ciclo de vida

Crea una clave aleatoria de 256 bits en el keystore al crear expresamente el
caso o al habilitar la función por el analista bajo el bloqueo del caso. Las
operaciones de lectura nunca crean claves. La entrada se identifica por UUID
del caso y es distinta de las claves de firma del
analista, de artefactos y del índice de búsqueda. Si la clave verificada no
está disponible, mantén el enmascaramiento opaco hasta que lo esté. Quedan
excluidos los digests sin clave y las claves de respaldo compartidas.

Calcula HMAC-SHA-256 sobre estas secuencias de bytes concatenadas en orden.

1. ASCII `irmind-case-email-pseudonym-v1` seguido de un byte cero.
2. UUID RFC 9562 de 16 bytes en orden de red.
3. Longitud de la dirección ASCII canónica como entero de 16 bits sin signo, en orden de red.
4. Dirección ASCII canónica.

Emite `[EMAIL_V1_` seguido del HMAC hexadecimal en minúsculas y `]`. El token
con clave evita un contador que dependa del orden. El digest completo conserva
la resistencia a colisiones de la salida HMAC elegida. Una dirección repetida produce el mismo token
en el caso entre sesiones, herramientas y modelos. Las claves por caso y el
UUID independizan los tokens de otros casos. No se escribe caché en claro ni
registro de correspondencias. El aviso nunca serializa la clave ni el correo.
La clave queda fuera del export. Conserva la clave al volver a cifrar el
keystore. Si se pierde o se elimina, conserva los seudónimos ya registrados y
vuelve al enmascaramiento opaco para las nuevas presentaciones. Conserva una marca de desactivación en el keystore original si eliminas la
entrada. Los casos importados o restaurados nunca reciben automáticamente
otra clave. Documenta el límite de
estabilidad al abrir el caso sin su keystore en otra máquina.

## Límites

En la evidencia se escapan las cadenas literales con forma de seudónimo antes
de insertar las marcas del control. Una marca copiada sigue siendo texto,
sin permisos ni capacidad de consulta. Ninguna API acepta la marca como
predicado alternativo de búsqueda de correo. La repetición y el contexto
conocido pueden revelar que varias menciones aluden a la misma dirección.
Esa igualdad es inherente a un token estable. Las direcciones no llegan a
logs, telemetría, prompts, informes ni respuestas por esta vía. El analista
mantiene su acceso local con la política y los controles de adquisición del caso.

Se aplaza la opción por caso para usar los correos reales. Ni la dirección
de loopback ni el nombre del proveedor acreditan un modelo local sin red.
Una futura opción requiere un proceso local acotado y autenticado, sin
reenvío remoto, confirmado por el operador y activado expresamente por caso.
El enmascaramiento sigue por defecto. También requiere una política para
conversaciones persistidas y exports. El cribado de secretos e instrucciones
se mantiene.

## Vectores sintéticos

El [JSON de vectores](../../development/case-email-pseudonym-vectors.json)
usa claves públicas de prueba. Cubre &#45;&#45;notify `analyst@example.invalid` en
`Arguments` de EVTX, mayúsculas en dominio y parte local, separación entre
casos y falta de clave. Las pruebas de integración comprobarán que prevalecen
los avisos de secretos o instrucciones y que una cadena literal no sustituye
un valor generado por el control.
