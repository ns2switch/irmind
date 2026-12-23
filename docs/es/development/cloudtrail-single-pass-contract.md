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

## Preparación de capturas en paralelo con el escritor ordenado

Los trabajadores abren y autentican capturas privadas, descomprimen,
parsean y mapean fuentes distintas a la vez. El escritor recibe los
resultados en el orden canónico de las rutas. Cada trabajador se comunica
por un canal sin cola de resultados terminados. Se conservan los
presupuestos de trabajadores y memoria. Con ocho CPU, el límite de 4 GiB
reserva memoria para el escritor ordenado y permite siete decodificadores.

Cada trabajador presupuesta 32 MiB para las filas proyectadas antes
de entregarlas como valores tipados. Antes de entregarlas comprueba los
mismos límites de fila y fuente, el SHA-256 de la captura, el CRC y la
identidad del fichero. Si la fuente supera la cota de memoria o necesita
ordenación, usa el temporal verificado de filas. El escritor asigna las
particiones, construye Parquet y consigna las fuentes.
