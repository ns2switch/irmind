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

## Cualificación de la ingesta

La primera comparación en build de release usó 80.000 ficheros CloudTrail
sintéticos y cuatro CPU lógicas. Se intercalaron seis ejecuciones con el mismo
binario y las mismas entradas. Todas completaron los 625 grupos de ingesta.

| Testigo | Segundos de ingesta, mediana (rango) | Segundos de escritura en auditoría, mediana |
| --- | ---: | ---: |
| Desactivado | 361,18 (360,60–366,05) | 13,01 |
| Activado | 382,19 (374,01–388,49) | 29,18 |

El caudal disminuyó un 5,50 %, por encima del límite del 3 %. Esta primera
comparación es anterior a la preparación anticipada del estado autenticado
siguiente.

Un segundo conjunto de seis ejecuciones intercaladas, con las mismas
entradas, midió la ruta revisada con preparación anticipada. Los tiempos
incluyen ingesta y publicación firmada en un caso nuevo.

| Testigo | Segundos de ingesta, mediana (rango) | Segundos de escritura en auditoría, mediana |
| --- | ---: | ---: |
| Desactivado | 362,90 (358,82–363,97) | 12,31 |
| Activado | 381,68 (376,56–389,71) | 29,31 |

El caudal disminuye un 4,92 % con la ruta revisada. El coste de escritura
sigue por encima del límite del 3 % para publicar.

En un ensayo sintético aparte se ejecutaron 100 aprobaciones con un proveedor
local simulado. La mediana de tres ejecuciones intercaladas por modalidad fue
de 6,78 s (6,48–7,58) sin testigo y de 22,72 s (20,66–23,73) con testigo. En
todas se completaron las 100 aprobaciones y se verificó la cadena del caso.

Un ensayo aislado de E/S en Linux midió 625 confirmaciones de caso en tres
ejecuciones por modalidad. Las medianas fueron 3,72 s con la base del caso
sola, 18,74 s con las dos sustituciones duraderas de fichero y 12,27 s con
dos transacciones en un WAL de SQLite independiente con `synchronous=FULL`.
Al descontar la base, el tiempo añadido baja de 15,02 a 8,55 s. La ruta WAL
es un prototipo. Hay que cualificar sus puntos de recuperación y repetir
las mediciones completas de ingesta y aprobaciones antes de evaluar su uso
en producción.


## Cualificación sobre el escritor paralelo de CloudTrail

El perfil se ejecuta en release con fuentes sintéticas. Mil fuentes producen
ocho transacciones de caso. El testigo de archivo registra ocho intenciones
y ocho promociones, con 16 sincronizaciones de fichero y 16 de directorio.
El prototipo WAL registra 16 commits con `synchronous=FULL`. Los contadores
excluyen la creación del caso y la inicialización del diario.

El prototipo de agrupación publica el prefijo validado de la ventana
preparada de CloudTrail en una transacción atómica. Conserva los límites de
Parquet y las entradas firmadas de cada grupo, vuelve a comprobar la identidad
de los originales antes de confirmar y conserva los artefactos Parquet
referenciados si el caso se confirmó y queda pendiente promover el testigo.
En una prueba de corte de proceso con 129 fuentes, la verificación recuperó
los dos grupos y la reanudación conservó el número de entradas firmadas.

### Ingesta de 80.000 fuentes

Seis ejecuciones intercaladas por diseño en release usaron cuatro CPU y
1,50 GB de entrada sintética comprimida. Cada tiempo es la mediana y el rango
de tres ejecuciones, incluida la adquisición, la escritura de Parquet y la
publicación firmada.

| Publicación atómica | Sin testigo | WAL | Pérdida de caudal | Commits de WAL |
| --- | ---: | ---: | ---: | ---: |
| Un grupo de fuentes | 180,40 s (165,51–196,38) | 202,40 s (158,81–208,38) | 10,87 % | 1.250 |
| Una ventana preparada | 183,91 s (154,16–184,75) | 185,35 s (183,31–192,64) | 0,78 % | 314 |

Cada ejecución admitió los 80.000 ficheros. Un caso de 80.000 fuentes pasó
de 625 a 157 transiciones del testigo. La mediana de tiempo de los commits
del WAL del testigo bajó de 8,00 a 2,13 s. Los rangos del tiempo total
incluyen la variación observada en las sincronizaciones ordinarias de Parquet.

Una serie aparte de seis ejecuciones cualificó el almacenamiento en archivo
en la candidata combinada. La mediana sin testigo fue de 191,73 s
(158,93–192,78 s) y con testigo de archivo, 185,48 s (178,42–190,40 s).
La mediana medida no muestra pérdida dentro de la variación de esta serie.
Las 157 transiciones efectuaron 314 sincronizaciones de fichero y 314 de
directorio. Cada ejecución verificó los mismos 10.966 artefactos Parquet
contra sus manifiestos firmados, con digest del inventario ordenado
`5d0d08957d3a8e7a21b4c73fe17c547ada9126c3f5ee72165c20ef3b9900ccbb`.

### Aprobaciones

Cada cifra es la mediana de tres rondas intercaladas por almacenamiento, con
100 decisiones y un proveedor simulado por ronda. El tiempo empieza después
de registrar la solicitud e incluye la aprobación, el despacho, la custodia
y el cribado.

| Límites de la transacción | Sin testigo | Testigo de archivo | Testigo WAL | Coste añadido de WAL |
| --- | ---: | ---: | ---: | ---: |
| Política y aprobación separadas | 62,68 ms | 183,34 ms | 126,77 ms | 64,09 ms |
| Política y aprobación en un commit | 32,25 ms | 52,11 ms | 44,09 ms | 11,84 ms |

Antes de agrupar, 100 decisiones hacían 500 transiciones. El almacenamiento
en archivo dedicó por decisión una mediana de 92,59 ms a preparar la
intención y 30,04 ms a promoverla, con 59,20 ms de sincronización de
directorio y 61,76 ms de fichero dentro de esas dos fases. El prototipo WAL
dedicó 34,01 ms a preparar la intención y 31,66 ms a promoverla, incluidos
65,36 ms en sus diez commits duraderos por decisión. Los tiempos de cada
fase incluyen las sincronizaciones que realiza. Registrar la solicitud
sumó otra transición del testigo de archivo, con 18,23 ms de preparación de
la intención y 6,17 ms de promoción. Los aproximadamente 160 ms de la
primera medición incluían la solicitud y el flujo completo de aprobación.

La agrupación redujo el recuento a 400 transiciones por 100 decisiones y
ocho commits de WAL por decisión. Las dos entradas firmadas se confirman
antes del despacho. Un corte entre la confirmación de la base de datos y la
promoción conserva las dos entradas y deja la llamada sin despachar. Las
dos series se ejecutaron con condiciones de disco distintas. Cada coste
adicional se calcula con su comparación intercalada.
