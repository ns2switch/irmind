# Revisión de la codificación de adquisición en caso 9 y V13

[English](../../development/acquisition-v13-wire.md)

Segunda revisión del diseño aprobado de adquisición. Esta propuesta cubre
los cuerpos de auditoría nuevos, la sección adicional de exportación y las
pruebas individuales de pertenencia. El sellado con indexación incompleta
requiere un contrato aparte. Los vectores prueban las secciones nuevas y los
bytes autenticados por cada digest de auditoría. Son componentes del paquete,
pendientes de la prueba de un export sellado completo.

## Codificación compartida

Todas las longitudes, recuentos y ordinales son enteros sin signo en big-endian.
`field(x)` es la longitud en bytes como `u32` seguida de `x`. `frame(x)` usa
`u64` y conserva el límite de 1 MiB de las tramas de metadatos. Los UUID ocupan
16 bytes en orden de red, primero el caso y después la adquisición. Cada hash
dentro del cuerpo ocupa 32 bytes SHA-256. `H` aplica SHA-256 a los bytes
indicados en orden. Cada dominio ASCII de abajo termina con un byte NUL.

Caso 9 y `IRMIND-EXPORT-V13\0` sustituyen los identificadores de caso 8 y
V12. La cabecera conserva la trama y sus campos JSON cerrados con `version=13`.
Las entradas firmadas conservan la codificación canónica `irmind-audit-v2\0`
y la firma Ed25519 del SHA-256 de la entrada canónica. Los códigos de tipo
son cadenas ASCII exactas. El payload representa el cuerpo binario en
hexadecimal minúsculo. El actor es Analyst, el origen es `system` y `evidence`
está ausente.

| Código de tipo | Dominio que precede los UUID de caso y adquisición | Bytes restantes |
| --- | --- | --- |
| `acquisition-batch-v1` | `irmind-acquisition-batch-v1\0` | Ordinal de lote `u64`, primer ordinal de fichero `u64`, número de hojas `u32`, raíz |
| `acquisition-complete-v1` | `irmind-acquisition-complete-v1\0` | Cinco `u64` (ficheros, bytes observados, legibles, acompañantes, fallidos), número de lotes `u32` y digest de cada lote en orden ascendente de ordinal |
| `acquisition-index-batch-v1` | `irmind-acquisition-index-batch-v1\0` | Ordinal de lote de indexación `u64`, digest de finalización, número de filas `u32` y compromiso de filas |

El digest de recibo es `H(cuerpo binario)`. La secuencia de auditoría, el hash
anterior y la firma lo autentican por separado. Los ordinales de lote y fichero
empiezan en cero. La finalización cubre cada lote una sola vez y en orden.
Sus recuentos coinciden con el inventario reconstruido. Los bytes observados
suman los tamaños presentes en las hojas. Un inventario vacío contiene cero
lotes de adquisición.

## Hojas de adquisición y pruebas

El cuerpo de hoja es `u64(ordinal de fichero) || field(ruta relativa UTF-8) ||
indicadores || u64(tamaño) opcional || hash opcional || disposición || motivo`.
El byte de indicadores reserva el bit 0 para el tamaño y el 1 para el hash.
El hash requiere tamaño. Código `0` es una fuente legible con los dos valores.
Código `1` es un acompañante legible con ambos valores. Su motivo es `0`.
Código `2` es fallo de adquisición con motivo `1` ilegible, `2` alterado o
`3` límite de tamaño. Una hoja fallida no afirma un digest admitido. Una ruta
mal formada o irrepresentable impide completar el inventario hasta que se
resuelva explícitamente.

El hash de hoja es `H(irmind-acquisition-leaf-v1\0, cuerpo)`. Un par usa
`H(irmind-acquisition-pair-v1\0, izquierda, derecha)`. Un nodo impar usa
`H(irmind-acquisition-odd-v1\0, hijo)`. Una sola hoja es su propia raíz.
Cada lote contiene al menos una hoja. Los ficheros son únicos y se ordenan
por bytes UTF-8 en toda la adquisición. Un lote contiene hasta 1.024 hojas
y se cierra antes si lo requiere el límite de 1 MiB por trama.

La prueba empieza con `irmind-acquisition-membership-v1\0`, digest del lote,
ordinal de fichero `u64`, `field(cuerpo)`, número de pasos `u32` y los pasos.
Código `0` indica hermano izquierdo y `1` derecho, ambos seguidos del hash.
Código `2` indica nodo impar sin hash. La dirección y la profundidad se
derivan del rango firmado. Se rechazan ordinales fuera de rango, rutas
distintas, pasos de más o de menos y recibos sin anclaje. El digest del lote
se resuelve contra su recibo firmado y la lista ordenada de la finalización.

## Indexación y sección de exportación

Cada fila de indexación contiene ordinal de fichero `u64`, resultado `u8`,
recuento de filas `u64`, presencia del conjunto `u8`, digest bruto del
conjunto si está presente, número de artefactos `u32` y sus digests brutos en
orden ascendente. Los resultados son `0` indexado, `1` vacío válido, `2`
rechazado por decodificador, `3` original alterado, `4` fallo de adquisición y
`5` acompañante. Solo `0` admite filas y referencias a artefactos y exige un
conjunto. El conjunto se vincula al hash de la misma hoja y se verifica su
linaje con los controles existentes. La clave combina finalización y ordinal
de fichero. Una segunda disposición terminal es inválida. El reintento de
un fallo requerirá una transición aprobada por separado. El compromiso es
`H(irmind-acquisition-index-rows-v1\0, field(fila_0), ..., field(fila_n))`
en orden ascendente de ordinal de fichero.

Después de las pruebas de runtime existentes, V13 añade un recuento `u64`
de tablas de adquisición, las tablas, un recuento `u64` de tablas de indexación
y esas tablas. Cada tabla es `frame(digest_recibo || u32(número_filas) ||
field(fila_0) || ...)`. Cada sección sigue el orden de secuencia de los
recibos. Los recibos y las tablas, sus recuentos y sus hashes deben coincidir.
La validación del export rechaza bytes adicionales al final de esta sección.

[Vectores reproducibles de V13, auditoría y Merkle](../../development/acquisition-v13-vectors.json)
· [Generador independiente en Python](../../development/generate-acquisition-v13-vectors.py)
