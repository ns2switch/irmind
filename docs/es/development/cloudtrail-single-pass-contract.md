# Contrato de adquisición de CloudTrail en una pasada · v0.8.8

[English](../../development/cloudtrail-single-pass-contract.md)

Aprobado para v0.8.8 con las comprobaciones de identidad del fichero descritas
abajo. Se mantienen el caso 8, V12, las identidades firmadas de las fuentes
y de Parquet y los ordinales. El contrato se aplica a CloudTrail gzip local.
Cuando todavía se desconoce el SHA-256 final o llegan filas desordenadas, usa un
spool privado y acotado.

## Adquirir y proyectar el mismo flujo

1. Abre bajo la raíz autorizada un fichero regular, sin seguir enlaces. Registra
   en una instantánea local el dispositivo o volumen, el inodo o identificador
   equivalente, el tamaño y la fecha de modificación con la máxima precisión
   disponible. Incluye el indicador de cambio cuando esté disponible.
   Conserva el descriptor. Incluye la muestra de detección en el
   mismo flujo desde el byte cero. Calcula el SHA-256 y cuenta todos los bytes
   comprimidos. Entrega esos mismos bytes al decodificador gzip multimembro y
   cuenta los bytes descomprimidos que llegan al parser JSON acotado.
2. Escribe filas sin firmar en un spool transaccional privado con cuota. Usa una
   referencia provisional a la fuente y el ordinal inmutable. Parsea y mapea
   una vez. Al cerrar el SHA-256, fija la clave de ordenación y ordena o fusiona
   el spool si hace falta, conservando el ordinal. No releas el original para
   ordenar. Si se solicita copia, guarda en paralelo el mismo flujo comprimido
   dentro de la cuota de copia.
3. Exige JSON completo, fin del flujo y comprobación del CRC y del tamaño de cada
   miembro gzip. Compara los bytes comprimidos con el tamaño al abrir y conserva
   el límite de 50 GiB descomprimidos. Registra una segunda instantánea desde el
   mismo descriptor al terminar la pasada. Si cambia, descarta la proyección y
   cualquier copia provisional. Deja el fichero pendiente para reintento con el
   error fijo `Source changed during acquisition.`
   Completa entonces los manifiestos y promueve los ficheros elegibles con el
   orden, las barreras de durabilidad y la transacción de custodia actuales.
   Las citas conservan SHA-256 y ordinal. Tras cancelar o reiniciar se pueden
   descartar spools sin confirmar y reanudar desde los recibos firmados.

Un CRC incorrecto al final descarta toda la proyección y la posible copia de
esa fuente, incluidas las filas de miembros anteriores válidos. Aplica el
resultado de fallo y la política de reintento por grupo existentes. No publiques
índice ni recibo de adquisición aceptada para esa entrada. Comprueba con un
corte simulado la cabeza de custodia y sus ficheros antes y después del reintento.

## Garantía del recibo

El hash de adquisición vincula los bytes comprimidos que produjeron la
proyección, con el enmarcado gzip validado. La ruta y los metadatos describen
el fichero abierto. Tras leer, comprueba los metadatos del descriptor y resuelve
la ruta registrada bajo la raíz autorizada, sin enlaces, justo antes del commit.
Compara la identidad de fichero y sus metadatos de cambio. Ante sustitución,
modificación, truncamiento, crecimiento o ausencia observables, rechaza.

La relectura actual prueba de forma independiente los bytes de la ruta en el
momento de esa comprobación. El recibo de una pasada compromete el flujo capturado.
La igualdad de metadatos no detecta toda escritura del mismo tamaño ni garantiza
que el sistema de ficheros entregó un estado de un solo instante. Para esa
garantía se requiere una instantánea estable o impedir escrituras durante la
adquisición. Una copia opcional conserva lo leído. Sin copia, verificar más
adelante puede detectar que la ruta cambió o que ya no existe.
`/verify <raíz>` en la TUI y `irmind verify <id> --source-root <raíz>` en la CLI
siguen calculando el hash de cada original y cotejándolo con el SHA-256 firmado
de adquisición. La reconstrucción también
calcula el hash de los originales que lee. Los entornos que exijan la
prueba independiente de los bytes en la ruta conservan la relectura actual.
Eliminarla bajo el contrato de captura es el cambio de custodia que se revisa.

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

En esta rama, la ingesta directa de CloudTrail gzip sin copia usa el digest
ya confirmado durante la admisión y la decodificación. Comprueba la instantánea
del fichero en el descriptor del decodificador al terminar y vuelve a resolver
la ruta bajo la raíz de origen justo antes de la transacción de custodia. Los
originales copiados y las demás fuentes conservan su verificación de bytes.
La admisión todavía descomprime el fichero para estimar la reserva hasta
conectar las filas provisionales y la ampliación de cuota al flujo de
adquisición único. La verificación contra originales sigue calculando el hash
de sus bytes en el momento de la comprobación.

El decodificador en streaming ya devuelve juntos el digest capturado, los
bytes comprimidos y el resultado del parseo. El flujo existente los comprueba
antes de la admisión. Esto prepara la vía del spool provisional, que todavía
debe fijar las coordenadas diferidas de los registros y aplicar su reserva
creciente de espacio. Se mantiene la comprobación previa que queda y la misma
prueba de custodia.

El prototipo del spool de captura reserva físicamente tramos de hasta 8 MiB
antes de añadir una trama sin firmar. Los spools del mismo grupo comparten una
capacidad acotada y conservan el margen configurado del sistema de ficheros.
Se comprueba el espacio al ampliar. Una ampliación denegada impide finalizar.
El último tramo se trunca antes de devolver su capacidad sobrante al grupo.
Las pruebas cubren una denegación por capacidad compartida, un reintento tras
liberar espacio y el digest de los bytes provisionales exactos. La prueba
cubre los spools de captura. La ruta de producción de una sola pasada todavía
debe compartir ese presupuesto con copias, tramos de ordenación y Parquet.

El spool privado ya se reproduce trama a trama, con un tamaño máximo por
trama. Comprueba el número de tramas, la longitud exacta y el digest. Un CRC
incorrecto al final o un byte alterado en el spool impide usar las filas
preparadas y libera el espacio. La prueba compara cada trama capturada con
los bytes canónicos del decodificador existente, con el mismo digest
autenticado de la fuente. El spool es espacio de trabajo desechable y la
representación firmada sigue siendo la misma.

La prueba de reproducción también reconstruye cada registro de origen tipado
con el SHA-256 final de la única captura del fichero comprimido. Las pruebas
comparan sus bytes canónicos con los de la decodificación con hash previo.
Cubren números exactos, marcas de tiempo de nanosegundos y ausentes, y rechazo
de cambios de ordinal. La trama privada usa el códec JSON acotado existente.
Vuelve a parsear la representación temporal de los campos y necesita una
medición de volumen del flujo completo antes de seleccionarla para producción.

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
La variante comprimida es una comparación experimental. Para activarla hay
que revisar el orden entre captura y decodificación y medir la ingesta completa.
