# Propuesta de evidencia ESE y de navegadores

[English](../../development/database-evidence-roadmap.md)

## ESE de Windows

| Orden | Artefacto | Primera proyección con valor forense |
| --- | --- | --- |
| 1 | SRUM, `SRUDB.dat` | Aplicación y sujeto de seguridad, intervalo, interfaz y bytes enviados y recibidos. Conserva como identificadores las referencias de aplicación y SID que no se resuelvan. Los contadores del intervalo no prueban conexiones individuales. |
| 2 | User Access Logging, `SystemIdentity.mdb`, `Current.mdb` y bases con nombre GUID | Dirección e identidad del cliente, rol del servidor, primer y último acceso observado y recuentos si existen. Distingue la vista en curso de la histórica y deduplica solo ante una identidad de registro verificada. |
| 3 | IE y Edge heredados, `WebCacheV01.dat` | Visitas y metadatos de caché de contenedores aprobados. Excluye valores de cookies, cabeceras y cuerpos de solicitudes. |
| 4 | Windows Search, `Windows.edb` | Identificador, tipo, ruta y fechas disponibles del elemento. Excluye cuerpos de correos indexados, contenido de documentos y credenciales. Cualifica por compilación de Windows y formato de almacenamiento. |
| Después | Catálogo de Historial de archivos | Metadatos de versión y ubicación de copia. Sepáralos de una apertura o ejecución del fichero. |

La primera entrega nativa es SRUM. UAL sigue tras su propia cualificación.
`ntds.dit` se aplaza. El alcance potencial se limita a metadatos de cuentas
y grupos, fechas de creación y modificación y atributos de inicio de sesión
identificados por nombre, con su semántica de replicación. Un futuro lector
debería aplicar una lista cerrada de atributos antes de materializar valores,
sin volcados arbitrarios ni enumeración de columnas por parte del modelo.
Quedan fuera los hashes de contraseñas, el historial de claves y los atributos
secretos o cifrados. Si no se puede demostrar la exclusión estructural, el
fichero sigue fuera del alcance. [Guía UAL de Microsoft](https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/final/en-us/microsoft-brand/documents/IR-Guidebook-Final.pdf#page=10).

Adquiere por separado la base y los logs de transacciones disponibles con
SHA-256. Ante un cierre sucio, marca como parcial la vista de la base sola.
Se pierden operaciones confirmadas que solo están en los logs y las páginas
ya escritas pueden reflejar momentos distintos de la recuperación. Si no se
puede leer de forma coherente, registra ese resultado. Un ensayo posterior
de reproducción usaría copias de trabajo enlazadas por hash y un contrato
propio de recuperación. El original permanece en solo lectura.

| Lector | Licencia e implementación | Cualificación |
| --- | --- | --- |
| Lector acotado en Rust | IRMind puede prohibir unsafe en su código. Tendría que mantener páginas, árboles, columnas, valores largos y compresión. | Superficie funcional mínima. Requiere pruebas diferenciales de revisiones, sumas, estado sucio, compresión y límites corruptos. |
| Lectores Rust existentes | Sootmark `ese` (MIT o Apache-2.0) declara solo lectura y cero dependencias. `ese-parser` 0.1.0 (MIT) proporciona cabeceras y lectura de páginas. El workspace anterior de Stroz Friedberg (Apache-2.0) tiene dependencias de compilación nativas según plataforma. | Auditar licencias y unsafe transitivo en la revisión elegida. Sootmark documenta 7 bits y XPRESS clásico, con XPRESS9/10 sin soporte. Contrastar esos modos con fixtures sintéticos de Windows 10 y 11. |
| `libesedb` | Biblioteca C LGPL-3.0-or-later con licencia aparte para sus herramientas. Se ejecutaría en un auxiliar de solo lectura y recursos acotados, con aislamiento verificado. | Referencia para diseños y compresión clásicos. Verificar de forma explícita XPRESS9/10. Revisar obligaciones de distribución y superficie de C y transitiva. El proyecto se declara experimental y tiene en curso el soporte de bases muy grandes. |

La revisión de fuentes no encontró declaraciones ni bloques `unsafe` de
Rust en `ese` de Sootmark en `3570ed9280f7` (2026-10-04). En `4cec464e472f`
(2025-10-29), Stroz Friedberg usa `unsafe` en llamadas a la API de Windows,
descompresión y conversión de fechas. `libesedb` registró actividad en
noviembre de 2026. Su código C requiere el aislamiento del auxiliar.
Sootmark publica una comparación con `libesedb` sobre 159 tablas y 51.041
filas. Cubre revisiones 0x11, 0x14 y 0x50, bases sucias y compresión clásica.
Estas cifras de cobertura proceden del proyecto. El rendimiento en IRMind
y la compatibilidad con XPRESS9/10 siguen sin medir.
[Fuentes y comparación de Sootmark](https://github.com/Sootmark/ese/tree/3570ed9280f7) ·
[Fuentes de Stroz Friedberg](https://github.com/strozfriedberg/ese_parser/tree/4cec464e472f) ·
[Fuentes de libesedb](https://github.com/libyal/libesedb/tree/79d84b552065).

Empieza comparando Sootmark con `libesedb` aislado y una referencia de Windows
sobre copias. Mide concordancia de tablas y filas, codificaciones desconocidas,
pico de RSS, filas por segundo, tiempo y tamaño enlazado en release. Separa la
E/S fría de la decodificación. Incluye páginas de 4, 16 y 32 KiB, valores
largos, 7 bits y variantes de XPRESS, bases sucias, ciclos, offsets imposibles,
sumas corruptas y límites de expansión. Quedan abiertas la medición de
rendimiento y la aprobación de dependencias de producción.
[Sootmark ESE](https://github.com/Sootmark/ese) ·
[ese-parser](https://docs.rs/crate/ese-parser/0.1.0) ·
[Stroz Friedberg](https://github.com/strozfriedberg/ese_parser) ·
[libesedb](https://github.com/libyal/libesedb) ·
[Variantes de compresión](https://github.com/StrongWind1/ntcompress).

Como vía provisional, procesa SRUM con SrumECmd y UAL con SumECmd sobre
copias de trabajo. Registra la versión, hashes de origen y derivados, y si
hubo reproducción o reparación. El adaptador de EZTools reconoce salidas de
SrumECmd. Cualifica las columnas de SumECmd y las exportaciones de Windows
Search antes de declarar cobertura de mapeo. Los mapas de Search de SQLECmd
corresponden a almacenamiento SQLite identificado por magia. Un `Windows.edb`
ESE necesita un exportador como `esedbexport`, con selección local de la
salida antes de ingerirla.
[SrumECmd](https://github.com/EricZimmerman/Srum) ·
[SumECmd](https://github.com/EricZimmerman/Sum) ·
[Mapas de SQLECmd](https://github.com/EricZimmerman/SQLECmd/releases).

## Evidencia de navegadores

Empieza con visitas y descargas de `History` de la familia Chromium, y
visitas y marcadores de `places.sqlite` de Firefox. Añade búsquedas de tablas
aprobadas y después Top Sites, Shortcuts, Network Action Predictor,
metadatos de extensiones, Preferences seleccionadas y Sessions de Chromium.
Firefox incluye después descargas, metadatos seleccionados de extensiones y
de sessionstore. Los valores de `formhistory.sqlite` quedan fuera de la
primera entrega. Añade después `History.db` y `Downloads.plist` acotado de
Safari. IE y Edge heredados dependen del trabajo de WebCache en ESE.

Usa listas cerradas de ficheros, tablas y columnas. Excluye Login Data,
contraseñas guardadas, valores de cookies, autocompletado sensible, datos de
pago y claves de perfil de Local State. Sessions y Preferences requieren una
lista cerrada antes de extraer valores. Los metadatos de cookies se pueden
reconsiderar si el lector excluye estructuralmente las columnas de valores.
El modelo y los diagnósticos quedan fuera de ese flujo de secretos.

Adquiere la base y cualquier WAL o journal desde una instantánea coherente.
Calcula sus hashes por separado. Abre copias aisladas con descriptores de solo
lectura o usa el modo inmutable de SQLite sobre una instantánea estable
verificada. Un auxiliar nativo puede usar espacio temporal privado para el
estado transitorio y tiene prohibido crear WAL o SHM junto a las evidencias.
Admite solo tramas WAL con suma correcta hasta el último commit completo
compatible con la base capturada. Un acompañante ausente o incompatible
produce una vista parcial. La recuperación de rollback journal requiere otra
decisión. [WAL de SQLite](https://www.sqlite.org/wal.html) ·
[Formato de SQLite](https://www.sqlite.org/fileformat.html) ·
[Opciones de apertura](https://www.sqlite.org/c3ref/open.html).

| Lector | Cualificación |
| --- | --- |
| Lector acotado en Rust | Un escáner fijo de árboles B evita un intérprete de SQL. IRMind debe acotar y validar enteros variables, desbordamientos de página, esquema, WAL y grafos de páginas hostiles. |
| Crate Rust puro | `sqlite-read` 0.1.0 (MIT) es un lector reciente de ficheros y WAL en solo lectura que declara cero dependencias y ausencia de unsafe. Compáralo con la referencia sobre instantáneas y somete páginas y acompañantes mal formados a fuzzing. Un motor Rust completo amplía el cierre y la superficie SQL. |
| SQLite en un auxiliar aislado | SQLite C, de dominio público, es la referencia de formato. Admite consultas fijas de solo lectura, deniega extensiones y SQL arbitrario, desactiva el esquema de confianza y acota caché de páginas, resultados y plazo. Cualifica el aislamiento en cada destino habilitado. |

`sqlite-read` publicó su primera versión el 2026-12-04. El lector SQLite de
solo lectura de Sootmark ofrece otra opción pequeña en Rust. Una inspección
de `a42d88199a70` (2026-10-04) no encontró declaraciones ni bloques `unsafe`
de Rust. SQLite C tiene mantenimiento independiente y la compatibilidad más
amplia como referencia. Las inspecciones de fuentes Rust no demuestran la
seguridad de los límites ni la compatibilidad con entradas mal formadas.
Prueba los lectores pequeños antes de seleccionar uno para producción.
[Release de sqlite-read](https://docs.rs/crate/sqlite-read/0.1.0) ·
[Fuentes de Sootmark SQLite](https://github.com/Sootmark/sqlite/tree/a42d88199a70) ·
[Historial de SQLite](https://www.sqlite.org/changes.html).

Compara las revisiones fijadas sobre las mismas instantáneas sintéticas.
Mide paridad exacta de filas, aislamiento WAL, rendimiento, tamaño enlazado
y pico de RSS. Registra las pruebas de solo lectura y entradas mal formadas.
[sqlite-read](https://docs.rs/crate/sqlite-read/0.1.0) ·
[Guía de seguridad de SQLite](https://www.sqlite.org/security.html).

Los vectores de tiempo usan UTC, aritmética comprobada y precisión de origen.
Rechaza desbordamientos, flotantes no finitos y ambigüedad sobre ausencias.
Aplica reglas de presencia por campo porque el cero también puede ser un valor
de relleno.

| Representación de origen | Entrada sintética | UTC esperado |
| --- | ---: | --- |
| Chromium WebKit, microsegundos desde 1601 | 11644473600000001 | 1970-01-01T00:00:00.000001Z |
| Firefox PRTime, microsegundos desde 1970 | -1 | 1969-12-31T23:59:59.999999Z |
| Safari, segundos desde 2001 | 0.125 | 2001-01-01T00:00:00.125Z |

Proyecta visitas, descargas, búsquedas e instalación de extensiones solo
cuando el origen establece el evento. Una extensión observada sin hora de
instalación es una observación de la instantánea. En ambas propuestas, conserva
CommonEvent y define un contrato para resolver el SHA-256 de origen, la tabla
y el identificador de registro. Las citas de filas procedentes de WAL también
identifican el hash del WAL y el commit aplicado. Los ejemplos y pruebas son
sintéticos.

Las URLs, los títulos y las búsquedas se tratan como texto no fiable. Un
futuro contrato de ContentGuard puede presentar componentes tipados y acotados
de la URL, omitiendo credenciales y valores secretos de la consulta, y seguir
cribando el texto decodificado y las concatenaciones entre campos. Prueba
confusables, instrucciones codificadas, indicios repartidos y tablas grandes
con muchas URLs. Conserva el acceso local del analista al original verificado
bajo los controles existentes. Mientras tanto, ejecuta Hindsight o herramientas
de KAPE sobre copias controladas y exporta solo visitas y descargas aprobadas.
plaso y EZTools admiten esquemas reconocidos. Cualifica nuevas proyecciones
sobre fixtures sintéticos antes de declarar cobertura.
[Hindsight](https://github.com/RyanDFIR/hindsight).
