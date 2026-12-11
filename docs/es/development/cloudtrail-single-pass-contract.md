# Contrato de adquisición de CloudTrail en una pasada · v0.8.8

[English](../../development/cloudtrail-single-pass-contract.md)

Aprobado para v0.8.8 con la enmienda de captura comprimida y las comprobaciones
de identidad descritas aquí. Conserva caso 8, V12, las identidades firmadas
existentes de fuente y Parquet y los ordinales originales. Se aplica a entregas
locales comprimidas con gzip de CloudTrail.

## Adquirir una vez y procesar la captura privada autenticada

1. Abre un fichero regular bajo la raíz autorizada sin seguir enlaces. Fija el
   descriptor y registra dispositivo o volumen, inodo o ID equivalente, tamaño,
   fecha de modificación y cualquier indicador de cambio disponible. Lee el
   original una sola vez desde el byte cero. Incorpora al flujo cualquier
   prefijo de detección. Calcula SHA-256 y cuenta los bytes mientras escribes
   esos mismos bytes comprimidos en un temporal del directorio privado del
   caso. Usa permisos restrictivos y reserva espacio antes de cada escritura.
   Comprueba de nuevo el descriptor inmediatamente después de la lectura.
   Ante un cambio de identidad o metadatos o un recuento distinto, descarta
   la captura y deja la fuente pendiente con el diagnóstico fijo
   `source hash mismatch`
2. Decodifica y proyecta desde la captura. En esa pasada vuelve a calcular
   SHA-256 sobre los bytes comprimidos que consume el decodificador y a
   contarlos. Exige que coincidan el digest y el tamaño de adquisición,
   verifica el cierre del JSON y el CRC y el tamaño de cada miembro gzip,
   y conserva el límite de 50 GiB descomprimidos. Si difieren el digest o
   el tamaño, usa el mismo diagnóstico fijo de adquisición. Mantén todas las
   filas en privado hasta completar las comprobaciones. Descarta también las
   filas de miembros anteriores válidos si el fallo llega al final. La
   ordenación conserva los ordinales originales y usa solo datos privados.
3. Antes de confirmar, resuelve el original registrado bajo la misma raíz sin
   seguir enlaces y compara su identidad y metadatos con los de adquisición.
   Un cambio descarta la proyección y deja la fuente pendiente. Publica los
   artefactos aptos con las barreras de durabilidad y la transacción firmada
   existentes. Elimina la captura privada al publicar, cancelar o revertir,
   y limpia los temporales propios tras un corte. Con `--copy-original`,
   publica esa misma captura verificada en la ubicación de originales
   direccionada por contenido, con el manifiesto y las comprobaciones de
   durabilidad actuales. La copia no requiere volver a leer el original.

Eliminar el temporal privado quita su entrada de directorio. El borrado de
los bloques físicos depende del sistema de ficheros y del dispositivo.

## Qué demuestra el recibo

El digest firmado compromete los bytes comprimidos capturados que produjeron
la proyección. La captura se autentica durante la decodificación, y la ruta y
los metadatos describen la adquisición del original. La identidad del fichero
y de la ruta detecta cambios observables, sustitución, truncamiento,
crecimiento y desaparición.

La prueba cubre el flujo exacto recibido del descriptor fijado. Un escritor
que actúe sobre el fichero en uso puede eludir la detección si restaura todos
los metadatos observables. La captura por sí sola tampoco demuestra que el
flujo representa un único instante del sistema de ficheros. Para esa garantía
hace falta una instantánea estable o un descriptor que excluya escrituras.
Una copia conservada mantiene exactamente los bytes capturados.
`/verify <raíz>` en la TUI y `irmind verify <id> --source-root <raíz>` en la CLI
siguen comparando el hash de los originales actuales con los digests firmados.
El nuevo orden y la sustitución de la lectura final de bytes en la ruta de
origen están aprobados para esta modalidad de captura.

## Espacio sin pasada previa de tamaño descomprimido

Reserva con aritmética comprobada y por grupo acotado. Mantén el techo de 50 GiB
decodificados y los límites de filas, grupos y trabajadores. Comparte entre
trabajadores una reserva inicial que quepa en disco. Mide bytes comprimidos y
expandidos, filas y tamaño codificado estimado. Amplía por tramos antes de cada
escritura privada o aplica contrapresión hasta reutilizar espacio. Presupuesta
el solapamiento de spool, ordenación, Parquet final, copias, margen de durabilidad
y trabajadores concurrentes. Cuenta el espacio recuperado cuando lo libere el
sistema de ficheros. Usa preasignación física o un volumen acotado cuando sea
posible. Un fallo de reserva o de disco detiene la fuente antes de publicarla,
limpia los ficheros privados e informa del espacio necesario y disponible.

La garantía pasa de reservar toda la expansión antes del parseo a reservar antes
de cada escritura privada. No garantiza que quepa una expansión desconocida si
otros procesos consumen disco. Para exigirlo, conserva una opción de admisión
por cota máxima. Prueba entradas muy comprimibles hasta el límite real, filas
anchas, poco espacio en cada fase, cancelación y reanudación. El ISIZE de gzip no
sirve como cota para un fichero no fiable.

## Qué verifica Parquet

El escritor cuenta y hashea los bytes finales, con pie y sincronización. Eso fija
su identidad. Antes de firmar, `publish_mapped_files` abre el destino sin enlaces,
comprueba hash y tamaño y valida el esquema V3 y el recuento del pie. Detecta un
destino previo distinto, corrupción, modificación o renombrado incorrecto. El
escritor ya conoce el esquema y el recuento esperados, pero no autentica una nueva
apertura por la ruta publicada. Un destino existente debe cotejarse antes de
reutilizarlo. Las lecturas posteriores, el sello y la exportación siguen
autenticando los bytes que reciben. El layout, los índices de página y las
coordenadas requieren sus propias comprobaciones.

Conserva el hash de publicación salvo que se apruebe una prueba que vincule un
descriptor retenido, staging inmutable y destino. Valida esquema y recuento con
el pie. Separa en el perfil las pasadas de hash de los pies, índices de página y
columnas proyectadas. El total medido de 711.724.238 B agrupa esas categorías y
no permite saber todavía cuánto se repite.

## Estimación y aceptación

Cada pasada del original de 1.000 ficheros leyó 194.733.307 B. Eliminar dos ahorra
389.466.614 B (2,00×) y una descompresión completa. Si Parquet y el resto se
mantienen, las lecturas pasan de 6,96× a 4,96× antes del nuevo tráfico de spool.
La referencia de 4,94 MB comprimidos/s equivale a unos 39,4 s. El ahorro bruto
sería el 28,7 % de bytes leídos, una estimación de E/S. No predice tiempo total.
Mide lecturas por descriptor, descompresión, parseo y mapeo, codificación, espacio
máximo en staging, sincronización y duración con los mismos fixtures, el perfil
realista de 10.000 fuentes y 2, 4 y 8 trabajadores. Compara identidades, citas y
verificación tras sellar, incluida la sustitución hostil por otro fichero del
mismo tamaño.

## Estado de la implementación

La ruta directa de ingesta local de gzip en la rama adquiere el original
comprimido en una captura privada con nombre. Registra el SHA-256 de
adquisición y la identidad del descriptor del original antes de usar la
captura. El decodificador vuelve a hashear la captura comprimida al
parsearla. El digest rechaza un cambio de cabecera aunque el CRC y el
contenido descomprimido coincidan. Antes de confirmar, la ruta del original
se abre de nuevo de forma segura para comprobar la identidad. Los bytes
proyectados no se vuelven a leer de ella en la ruta CloudTrail correcta.

Para una copia del original, el escritor publica el mismo temporal y compara
la copia final con el digest de adquisición. Sin copia, el grupo elimina la
captura temporal cuando la libera. Los fallos de preparación o publicación
descartan las salidas temporales. Las pruebas cubren la sustitución del
original, la alteración de la captura, una copia con el mismo inodo y digest,
un fallo tardío de CRC y la denegación de espacio de normalización.

La candidata actual usa una reserva física compartida para las capturas,
los temporales de filas normalizadas y tuplas de mapeo, los tramos de
ordenación y Parquet. Descomprime cada captura una vez. La misma lectura
cuenta los bytes descomprimidos, comprueba el SHA-256 y valida el tráiler
de cada segmento gzip. Se mantienen los límites de bytes descomprimidos y
de filas normalizadas por fuente. La proyección queda en un temporal
privado hasta poder ordenarla y pasarla al escritor Parquet. Los registros
fuera de orden ya se pueden tratar sin volver a descomprimir la captura.
El grupo conserva el margen de espacio obligatorio y las comprobaciones
de publicación.

## Medición por volumen de las representaciones temporales

Prueba de release con un trabajador y tres pasadas de cada modo sobre los
mismos 1.000 ficheros sintéticos. Contienen 193.605.922 bytes comprimidos,
2.352.082.046 bytes descomprimidos y 1.213.541 registros. La prueba cubre
adquisición, decodificación JSON y spool opcional. Quedan fuera mapeo,
ordenación, escritura de Parquet y publicación de custodia. Todos los modos
leen cada original una vez.

| Prueba | Mediana en segundos (rango) | MB comprimidos/s | Bytes temporales escritos y leídos, cada uno |
| --- | ---: | ---: | ---: |
| Decodificación y hash | 14,86 (14,03–21,97) | 13,03 | 0 |
| Reproducción de filas tipadas mediante JSON | 40,59 (35,34–47,91) | 4,77 | 2.381.194.030 |
| Captura comprimida y decodificación de la instantánea privada | 23,20 (14,20–23,57) | 8,34 | 193.605.922 |

La reserva física compartida se prueba con una fuente capturada, un tramo de
fusión y un escritor Parquet real. El spool JSON amplifica la E/S temporal
12,30 veces por dirección. La instantánea comprimida la mantiene en 1 vez.
Compara la identidad del descriptor antes y después de leer el original y
recalcula el digest y comprueba el CRC gzip al decodificar la instantánea.
Se descartan las salidas provisionales si los bytes cambian o el CRC falla.
El orden de la variante comprimida está aprobado. Sigue pendiente cualificar
la ingesta completa.

## Medición anterior de la ingesta completa

El ensayo de release ejecutó adquisición directa, decodificación JSON,
mapeo, ordenación, escritura de Parquet, verificación de artefactos y custodia
firmada para las 10.000 entregas generadas. Cada repetición usó cuatro CPU
lógicas y un caso sintético nuevo. El corpus contiene 1.935.022.600 bytes
comprimidos, 23.556.572.600 bytes descomprimidos y 12.144.213 registros de
entrada. El ensayo seleccionó explícitamente el decodificador CloudTrail.
Los tiempos excluyen la detección de formato de la CLI, el sello y el export.

| Ejecución | Tiempo total de ingesta | MB/s comprimidos | MB/s descomprimidos |
| --- | ---: | ---: | ---: |
| 1 | 554,05 s | 3,49 | 42,52 |
| 2 | 439,77 s | 4,40 | 53,57 |
| 3 | 386,63 s | 5,00 | 60,93 |
| Mediana | 439,77 s | 4,40 | 53,57 |

Las tres admitieron todas las fuentes. La mediana de la fase de admisión
empleó 14,86 segundos acumulados midiendo expansión y comprobando CRC
preliminar. El parseo necesitó 168,71 segundos acumulados sin contar sus
callbacks. Son tiempos que se solapan entre trabajadores y con la escritura.
Para mejorar sigue pendiente evitar la inflación privada preliminar y
coordinar la reserva de espacio de todas las escrituras derivadas. La
mediana queda por debajo del objetivo de rendimiento.

Para reproducirlo, ejecuta `generate_cloudtrail_volume.py` y la prueba bajo
demanda de release `benchmark_cloudtrail_volume_phases` con
`IRMIND_BENCH_CLOUDTRAIL_FILES=10000`, `IRMIND_BENCH_CLOUDTRAIL_WORKERS=4`
e `IRMIND_BENCH_CLOUDTRAIL_ROOT` apuntando a la evidencia generada. Fija
cuatro CPU lógicas para comparar.

## Prototipo de reserva temporal compartida

El primer prototipo amplía la reserva física de la captura comprimida a
Parquet. Sobre las primeras 1.000 fuentes del perfil realista
(194.733.307 bytes comprimidos), tres ejecuciones por variante con cuatro
CPU lógicas fijas dieron estos tiempos de la ingesta completa.

| Variante | Mediana (rango) | MB/s comprimidos |
| --- | ---: | ---: |
| Captura privada | 33,49 s (33,21–37,89) | 5,81 |
| Captura privada y reserva compartida con Parquet | 33,78 s (33,28–33,91) | 5,77 |

El prototipo ampliado también comparte la reserva con las filas
normalizadas, los tramos de ordenación y las tuplas de mapeo. Esos cambios
no se incluyen en la tabla. La reserva se libera al retirar los ficheros
temporales y comprueba la capacidad física antes de escribir. Hasta poder
verificar el límite de bytes de entrada durante la propia decodificación,
la comprobación previa de expansión de la captura sigue siendo necesaria.

El prototipo ampliado de reserva compartida completó tres ingestas nuevas
del perfil de 10.000 fuentes con cuatro CPU lógicas. Estas mediciones
incluyen todos los escritores temporales indicados arriba, el Parquet
mapeado y la custodia.

| Ejecución | Tiempo total de ingesta | MB/s comprimidos | MB/s descomprimidos |
| --- | ---: | ---: | ---: |
| 1 | 395,97 s | 4,89 | 59,49 |
| 2 | 369,13 s | 5,24 | 63,82 |
| 3 | 361,68 s | 5,35 | 65,13 |
| Mediana | 369,13 s | 5,24 | 63,82 |

Las tres admitieron las 10.000 fuentes. Las dos series de ingesta completa
se ejecutaron en tandas distintas. Miden el rendimiento alcanzado por cada
implementación, sin aislar el coste de la reserva. Ambas versiones
descomprimen el temporal durante la comprobación previa y la decodificación.

## Latencia de almacenamiento simulada y fases de CPU

La candidata de una sola descompresión se midió en release con cuatro CPU
lógicas fijas. Cada ejecución ingirió la misma muestra sistemática de 1.000
fuentes del perfil de 10.000 en un caso nuevo. La muestra contiene
194.733.307 bytes comprimidos y 2.370.837.087 descomprimidos. Cada ejecución
comprobó 1.000 llamadas de decodificación de captura y cero bytes leídos
por la comprobación previa de expansión. La prueba de registros fuera de
orden conserva los ordinales con una única descompresión y verifica la
cadena de custodia.

La variante de almacenamiento lento añade 2 ms tras cada `fsync` o
`fdatasync` real que termina bien mediante
`scripts/benchmark_cloudtrail_sync_delay.c` en Linux. Cada ejecución añadió
la espera a 368 llamadas a `fsync`. No hubo llamadas a `fdatasync`.
La prueba simula una mayor latencia de sincronización del almacenamiento
de adquisición y del caso. Las tasas de transferencia y búsqueda siguen
siendo las nativas. Usa el mismo binario y pasa `LD_PRELOAD` solo al
subproceso de la prueba sintética. Compila el auxiliar con
`cc -O2 -Wall -Wextra -Werror -fPIC -shared scripts/benchmark_cloudtrail_sync_delay.c -o "$scratch/sync-delay.so" -ldl -pthread`.

| Mediana de tres | Nativo | 2 ms por sincronización |
| --- | ---: | ---: |
| Ingesta, mediana (rango) | 64,57 s (62,15–83,94) | 67,82 s (66,41–70,78) |
| Caudal comprimido | 3,02 MB/s | 2,87 MB/s |
| Caudal descomprimido | 36,72 MB/s | 34,96 MB/s |
| Captura y hash de adquisición, CPU | 0,58 s | 0,59 s |
| Decodificación, mapeo y filas temporales, CPU | 58,42 s | 64,19 s |
| Relectura de filas y escritura de Parquet, CPU | 36,33 s | 39,29 s |
| Decodificador fuera de sus callbacks, tiempo acumulado | 17,72 s | 17,65 s |
| Sincronización de Parquet, tiempo transcurrido | 1,28 s | 2,08 s |
| Firmas de custodia, tiempo transcurrido | 0,031 s | 0,032 s |

La CPU suma el tiempo de ejecución de los hilos participantes. Las fases y
sus callbacks pueden solaparse y su suma no predice la duración. La muestra
ordinaria siguió la ruta ordenada y no necesitó ordenación externa. El
incremento de sincronización es coherente con la espera simulada. Los rangos
de duración se solapan. La ruta sigue materializando filas normalizadas
como JSON temporal y releyéndolas para escribir Parquet. El perfil señala
que merece la pena medir esa materialización por separado y solapar la
preparación con el escritor ordenado antes de elegir la candidata de
rendimiento.

Una calibración independiente sobre los mismos 1.000 ficheros descomprimió
2,37 GB y comprobó el CRC con el lector gzip existente, sin parsear los
registros. Usó 1,21 s de CPU (1,20–1,23 s en tres ejecuciones de release).
Para reproducirla, activa `IRMIND_BENCH_CLOUDTRAIL_INFLATE_CALIBRATION=1` en
la prueba por fases. Esta medición permite ordenar los costes. La ruta de
ingesta combina gzip y parseo JSON con otro patrón de lectura.

## Medición del volumen completo con una sola descompresión

Cada una de las tres ejecuciones de release con cuatro CPU lógicas fijas
ingirió en un caso nuevo los 10.000 gzip sintéticos completos
(1.935.022.600 bytes comprimidos y 23.556.572.600 descomprimidos). Cada
ejecución contó 10.000 llamadas de decodificación de captura y cero bytes
en la comprobación previa de expansión. El intervalo medido incluye mapeo,
ordenación, escritura de Parquet, verificación de artefactos y custodia
firmada. Quedan fuera la detección de formato de la CLI, sellado y export.

| Ejecución | Segundos de ingesta | MB/s comprimidos | MB/s descomprimidos |
| --- | ---: | ---: | ---: |
| 1 | 653,19 | 2,96 | 36,06 |
| 2 | 677,92 | 2,85 | 34,75 |
| 3 | 613,44 | 3,15 | 38,40 |
| Mediana | 653,19 | 2,96 | 36,06 |

La mediana de CPU por fase fue 5,14 s para adquisición y hash,
540,63 s para decodificar, mapear y preparar filas temporales, y
323,18 s para releerlas y escribir Parquet. La codificación y E/S de
Parquet sumaron 108,32 s transcurridos y la sincronización de
ficheros 21,55 s. La firma requirió 0,271 s transcurridos y la
escritura de auditoría 1,56 s. El corpus de volumen no requirió
ordenación externa. Los contadores de CPU se acumulan entre hilos y las
fases pueden estar anidadas.

El caudal mediano queda por debajo de los 5,24 MB/s comprimidos de la
medición anterior y del mínimo de 8,5 MB/s. Las mediciones corresponden a
tandas distintas. Reutilizar el directorio del caso y el búfer de lectura
reduce el coste de la relectura. La relectura secuencial de JSON temporal y
Parquet siguen teniendo un coste alto. Falta medir el solapamiento de la
preparación acotada con el escritor ordenado y el coste de un temporal
tipado antes de elegir una candidata de rendimiento.
