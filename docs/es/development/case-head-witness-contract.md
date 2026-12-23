# Cabeza local autenticada del caso

**Aprobado para v0.8.10.**

## Comportamiento actual

Una instancia nueva de v0.8.6 aceptó un caso sintético sin sellar tras
eliminar su última entrada firmada de hallazgo. Las firmas, la secuencia
y los enlaces restantes pasaron la verificación. El caso carecía de
sello y v0.8.6 conservaba su punto verificado solo en la memoria del
proceso. La verificación de una sesión actual puede comparar la cabeza
que observó antes. El sello firmado fija el final de un caso sellado
desde la primera apertura.

## Registro y límite de confianza

Conservar un registro de cabeza y un índice de altas fuera de la base
del caso y de sus copias de seguridad. Guardarlos en el almacenamiento
protegido de la instalación. Usar un secreto independiente del keystore,
generado por IRMind, con HKDF-SHA-256 y dominio
`irmind-case-head-key-v1`. Las claves de firma Analyst y Agent son
independientes. Autenticar cada registro canónico con HMAC-SHA-256 en el
dominio `irmind-case-head-record-v1`. El registro vincula la instalación,
el UUID del caso, la época de la clave, la última secuencia cubierta y
el SHA-256 de su entrada firmada. Autenticar también el índice de altas,
de modo que la ausencia del registro de un caso dado de alta sea un
fallo de verificación. Cambiar la época o dar de baja un caso requiere
una operación expresa y autenticada. Conservar la clave y los registros
fuera de los medios habituales de restauración del caso.

La propuesta detecta la sustitución o el truncado del caso si la
instalación conserva su registro actual. Un HMAC autentica un registro
y no prueba que la copia local sea la más reciente. Detectar la
restauración conjunta de un caso y su registro a un estado anterior
coherente requiere un respaldo independiente de confianza o un servicio
monótono externo.

## Escritura y recuperación

Mantener el bloqueo exclusivo del caso desde la comparación hasta el
fin de la escritura. Por cada escritura atómica o lote, persistir una
intención autenticada con la cabeza actual verificada y la candidata
firmada. Sincronizar la intención y su directorio. Hacer duradera la
transacción existente y después promover y sincronizar atómicamente el
registro nuevo antes de confirmar el éxito. Los lectores comprueban
si hay una intención bajo ese mismo bloqueo.

Durante la recuperación, autenticar la intención y la cadena hasta la
candidata. Si coincide, terminar la promoción pendiente. Si solo queda
el prefijo anterior, el estado es ambiguo: pudo fallar la transacción
o pudo restaurarse el caso tras confirmarla. Marcar el caso como
pendiente de recuperación y bloquear las escrituras hasta que el
analista coteje registros de confianza o restaure el sufijo esperado.
Una cabeza distinta, un MAC inválido o la ausencia del registro
esperado también requieren recuperación. La eliminación usa una marca
autenticada junto con la intención de borrado existente. Al abrir por
primera vez un caso anterior, se registra su cabeza después de verificarlo
por completo. El aviso identifica esa primera observación y explica el
límite de su protección.

Si el keystore no está disponible, la verificación de la cadena o del
sello puede indicar lo que prueban las claves públicas de confianza.
Mostrar que el registro no está disponible y supeditar las escrituras
firmadas a recuperar el acceso. En otra máquina se puede verificar la
cadena portátil. La detección independiente de retrocesos requiere
trasladar de forma segura el registro actual y el material de confianza
autorizado de la instalación, o una cabeza de confianza independiente.
El alta en la máquina nueva fija su primera cabeza observada. Restaurar
un caso antiguo en la misma máquina con un registro más reciente muestra
la discrepancia de secuencia y conserva ambos registros. La recuperación
exige una decisión explícita del analista.

La propuesta añade estado local autenticado fuera del caso. Se conservan
el caso 8, el export V12, los dominios de firma y la codificación de la
cadena firmada. La cualificación debe cubrir todos los escritores
actuales, los fallos entre las dos escrituras duraderas, las sesiones
concurrentes, la instalación y el caso incorrectos, las restauraciones
antiguas, el keystore ausente y la rotación. Mide también las
sincronizaciones añadidas.

## Cobertura de los escritores

La creación de casos, los cambios de alcance, los hallazgos, las aprobaciones,
los informes y el sellado avanzan la cabeza mediante la transacción de la
entrada firmada. La ingesta con mapeo, Sigma y las demás escrituras por grupo
usan la misma transición para la última entrada de la transacción. Las
consultas coordinadas a fuentes avanzan la cabeza en la transacción SQLite
que guarda también su estado de envío. El borrado firmado usa una marca de
borrado autenticada, vinculada a su recibo global.

Los recibos de cancelación del diario operativo separado comprueban la cabeza
del caso antes de escribirse. El testigo cubre la cadena de auditoría del caso.
El diario operativo independiente queda fuera de su alcance.

Usa **Migrate secrets backend** en `/settings keystore` y reinicia. El
reinicio cierra el motor antes de adquirir los bloqueos exclusivos de
la configuración y la generación de claves de la instalación. La
transferencia autentica el inventario y comprueba el alta en el keystore
de cada testigo y marca de borrado. Verifica las altas y la raíz del
destino antes de guardar su selección. El origen se conserva. Si la
transferencia se interrumpe, el backend original sigue seleccionado y
se pueden reutilizar las altas verificadas al reintentar. Cierra las
demás sesiones de IRMind antes de reintentar. Una discrepancia en un
alta o en la raíz requiere reconciliación. Cambiar solo el backend de
firma conserva el testigo en el backend de secretos seleccionado.

La prueba de ida y vuelta entre archivo cifrado y SO pasó con una colección
aislada de Secret Service en Linux. Rechazó la migración durante una sesión
activa, verificó una escritura firmada después del cambio y detectó un
registro de testigo ausente cuya alta seguía presente. La rotación en el
backend del SO dejó obsoletas las credenciales del archivo de origen. Las
credenciales rotadas se trasladaron a un archivo cifrado nuevo y verificaron
el caso actual.

Si la base de datos pudo haber confirmado la transacción, se conservan los
Parquet y las pruebas de informes y Sigma a los que el recibo pueda apuntar.
La verificación siguiente autentica la cabeza nueva antes de completar la
promoción. Si el fallo se produjo con certeza antes de confirmar la
transacción, se retiran los ficheros recién preparados como de costumbre.
