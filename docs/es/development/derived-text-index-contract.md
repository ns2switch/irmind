# Índice derivado de búsqueda de texto

Estado **Diseño aprobado. Dependencia aprobada para el prototipo. Producción
pendiente**. Cualificarlo para v0.8.6, después de v0.8.4 y del parche de PCAP.
El caso sigue siendo 8 y la exportación V12. Se conservan el registro de
custodia y la verificación del export. La cualificación controla la activación.

## Autoridad y cobertura

Solo los Parquet firmados aportan hechos. La caché guarda el SHA-256 de la
fuente y el ordinal base cero bajo la generación autenticada de artefactos.
La posición de artefacto y fila es una pista descartable. El índice contiene
términos y referencias. El modelo recibe filas de Parquet verificadas contra la
consulta y su alcance, con ContentGuard y el mismo bloque con nonce. La caché
no devuelve texto de evidencia ni rutas locales.

La cobertura consta de los digests de los artefactos activos indexados por
completo, sus recuentos y la versión del esquema. Una fuente nueva o la
sustitución de un artefacto invalida su cobertura. Añadir un recibo que no
cambia el inventario permite reutilizarla. Cero coincidencias solo es
concluyente si toda la cobertura se autentica y el plan de búsqueda no pierde
resultados. Completa con Parquet las particiones pendientes. Si se agota el
plazo o alguna no verifica, declara cobertura parcial incluso con cero filas.
Una referencia inválida emite un código fijo, invalida el segmento y activa
Parquet. El diagnóstico no incluye rutas de ficheros del índice.

## Acceso a ficheros, integridad y concurrencia

Fijar `tantivy =0.27.0`, con `default-features = false` y `lz4-compression`.
El `Directory` propio usa lecturas ordinarias y devuelve bytes propios. Abre
bajo el directorio privado, con nombres generados por el motor, sin seguir
enlaces ni volver a abrir por nombre. Rechaza escapes, archivos adicionales,
enlaces y entradas especiales. Verifica tamaño y SHA-256 de todo fichero
desde el descriptor abierto antes de entregar un byte a Tantivy. Durante
esa pasada retiene hashes de bloques de 64 KiB en memoria. Cada lectura
posterior copia y verifica los bloques que cubren el intervalo sobre el mismo
descriptor. Cualquier mutación o reemplazo posterior falla de forma cerrada.
La regla se aplica también a los ficheros de metadatos de Tantivy.

Registra en una transacción de la base del caso cada nombre, tamaño, SHA-256,
generación, esquema y cobertura. Una base manipulable junto con sus ficheros
admite que alguien sustituya a la vez los bytes y sus hashes. Por eso
se autentica el manifiesto canónico de caché con HMAC-SHA-256, dominio
propio y clave de la instalación guardada en el keystore existente. Vincula
UUID del caso, cobertura autenticada, generación, esquema y lista completa de
ficheros. Solo el constructor de IRMind crea esa autenticación tras verificar
los Parquet y publicar los ficheros de forma durable. No es una firma del
analista ni un recibo de custodia. El proceso de IRMind y el keystore son la
raíz de confianza. Si el keystore está bloqueado o ausente, el tag falla, el
esquema es antiguo o cambia un hash, la búsqueda usa Parquet. Un proceso
reutiliza sus descriptores verificados mientras la generación y la época de
la clave estén vigentes y el keystore siga desbloqueado. Las pruebas incluyen
la sustitución conjunta del fichero y su hash y la mutación tras verificar.

### Derivación y rotación de la clave de caché

En la primera construcción atendida con el keystore desbloqueado, genera
una raíz de 32 bytes mediante el CSPRNG del sistema operativo. Guarda la raíz
y una época creciente de 64 bits sin signo en una sola entrada del keystore
reservada al índice de texto. El servicio local de caché puede acceder a esa
entrada, separada de las credenciales de herramientas, proveedores y firma,
incluida la clave de Analyst. HKDF-SHA-256 recibe la raíz y la sal ASCII
`irmind-text-index-root-v1\0`. La información de HKDF concatena el ASCII
`irmind-text-index-manifest-mac-v1\0`, los 16 bytes canónicos del UUID del
caso y los 8 bytes de la época activa en orden big endian. Cada `\0` es un
solo byte cero. Los 32 bytes derivados son la clave HMAC del caso. Usa dominios
fijos, comprobación del tag en tiempo constante y borrado de los búferes de
claves. El índice, la base del caso, los logs y el export carecen de material
de clave. El manifiesto incluye la época pública.

Rota tras un restablecimiento atendido de la clave de caché, al recuperar un
keystore sin la raíz, ante sospecha de exposición o al cambiar la versión de
derivación. Guarda raíz y época en la misma operación del keystore, cierra
los descriptores anteriores y reconstruye desde Parquet firmado cuando sea
necesario. Una entrada restaurada o ausente sin época anterior fiable
inicia una raíz y un espacio de caché nuevos. Las generaciones actuales
exigen la raíz y época activas. Una release, una reconstrucción ordinaria o
rotar la clave de Analyst conserva la clave de caché. Con el keystore
bloqueado, las lecturas usan Parquet y se pospone la construcción. Al
bloquearse, los lectores borran sus claves y cierran los descriptores.

Un único escritor adquiere una reserva exclusiva para preparar su generación
privada. Varios lectores retienen su generación consistente. Cada lote se
reanuda solo si sus metadatos durables se autentican. Una caída preserva
la generación anterior. El comando propuesto es
`irmind case reindex <CASE_ID> --search`, con reserva y progreso propios.
Un caso sellado puede reconstruir el índice. La caché queda fuera del sello,
la reconstrucción exacta y el export.

## Consultas

Conserva alcance, intervalo, orden determinista y coincidencia de todas las
palabras de la búsqueda actual. Usa el índice para una consulta existente si
sus candidatos forman un superconjunto demostrable de los resultados de
Parquet. Las subcadenas que el índice no pueda representar van a Parquet.
Los términos exactos son un modo explícito y acotado.

| Término | Normalización exacta |
| --- | --- |
| IPv4 e IPv6 | Familia y dirección binaria. Formas equivalentes de IPv6 comparten término. Sin prefijos por defecto. |
| Hashes | Longitud y algoritmo, hexadecimal en minúsculas. |
| ARN | Conserva mayúsculas y toda la estructura de `:` y `/`. |
| Rutas Windows | Valor original y comparación explícita sin distinguir mayúsculas según la semántica de Windows. Conserva componentes, unidades y UNC. |
| Rutas Unix | Distingue mayúsculas, preserva barra inicial y componentes, y nunca resuelve rutas. |
| Dominios | Etiquetas ASCII sin distinguir mayúsculas, regla IDNA documentada y tratamiento de un punto final. |
| Cuentas | Separa alcance y `DOMINIO\usuario` de `usuario@dominio`. Solo aplica plegado a fuentes con semántica de cuenta confirmada. |
| ID de evento | Decimal canónico con canal y proveedor como selectores independientes. |
| Agentes de usuario | Valor exacto completo más su representación para búsqueda de texto. |

`10.1.2.3` nunca coincide con `10.1.2.30` en modo exacto. Prueba IPv6
canónica, Unicode confuso, controles, rutas, ARN y proveedor y canal del ID.
Máximo de 4 KiB, 12 cláusulas y 1 KiB por término. El modo exacto no admite
expresiones de Tantivy, comodines, búsqueda borrosa ni regex. La ruta de
subcadenas conserva sus límites. Una consulta que alcanza un límite indica
cobertura parcial.

Agrupa las referencias por fuente y artefacto autenticados y lee una vez los
grupos de páginas requeridos de Parquet. Si no hay índices de página válidos,
usa la lectura secuencial acotada. Verifica hash, ordinal, alcance y predicado
antes de citar o mostrar. El objetivo es 50 filas verificadas en menos de
300 ms sobre 80.000 fuentes, juntas y dispersas. Mide aparte la comprobación
en frío de artefactos e inclúyela en la latencia extremo a extremo en frío.
El objetivo de búsqueda es menos de 1 s. Respeta el menor límite del
consumidor, con un máximo general de 50 filas devueltas.

## Recursos y cualificación

Un escritor por caso, 64 MiB iniciales de asignación repartidos por hilos y
máximo de cuatro workers descontados de `max_parallel_workers`. Una fusión de
prioridad baja a la vez dentro del mismo presupuesto. Acota cola de entrada,
búfer de lecturas verificadas y espacio de fusión. Mide el RSS además de la
asignación del escritor. Cualifica cada perfil antes de fijar sus límites de
producción. La ingesta publica los Parquet firmados primero, y la caché se
construye en segundo plano desde entonces. Reserva segmentos activos,
preparados y en fusión. Ante falta de espacio o fallo de E/S, abandona el lote,
conserva la generación anterior y vuelve a Parquet con aviso fijo. El fallo
no añade recibos a la cadena de custodia.

Mide en release y cuatro núcleos lógicos con CloudTrail sintético gzip. Usa
80.000 fuentes y el perfil realista de 10.000. Publica los tres ensayos y su
mediana de tiempo de construcción, impacto en ingesta, tamaño frente a Parquet
y a la entrada comprimida, RSS máximo, apertura, latencia extremo a extremo
y fase de 50 verificaciones. Compara citas ordenadas con la búsqueda actual y
explica las diferencias intencionadas del modo exacto. Cero filas sin verificar.
Prueba caché borrada, truncada, de otro esquema, referencias y hashes
manipulados, mutación tras abrir, truncamiento de una escritura y reanudación,
falta de espacio, reconstrucción tras sellar, lectores simultáneos y consultas
hostiles. Las pruebas de corrupción comprueban que IRMind rechaza los bytes
antes de pasarlos a Tantivy. Verifica compilaciones reproducibles y tamaño
final con y sin la feature en los cinco destinos.

## Dependencia

El árbol independiente resuelve 121 paquetes entre destinos. `cargo-audit`
y `cargo-deny` con la política de IRMind pasan sobre esa resolución. En los
cinco triples, Cargo unifica `safe-decode`, `safe-encode` y `checked-decode`
para `lz4_flex 0.14.2`. El árbol evaluado excluye `memmap2`, `zstd`, `zstd-sys`
y `cc`. Tantivy declara MIT y MSRV 1.88. El MSRV declarado más alto del árbol
resuelto es 1.90. El inventario incluye licencias, checksums, dependencias y
features por destino y ficheros candidatos para revisar `unsafe`. El inventario
léxico incluye código por plataforma y pruebas. Sigue pendiente medir qué
`unsafe` llega al binario y a las rutas de índice y rehacer ambos audits con
el lockfile integrado. La release 0.27.0 corrige fallos con índices corruptos
y consultas patológicas. La admisión de ficheros precede a las lecturas del
crate y el planificador se queda en la interfaz cerrada de IRMind.

Las cifras aportadas de 7,4 s y 104 MB para 1 M de filas, 32,3 s y 409 MB para
4 M, consultas de 0,01 a 22 ms y unos 6 MB enlazados corresponden a la prueba
aislada. La cualificación completa, con Parquet y `Directory` propio,
requiere el contrato y la dependencia aprobados.

[Inventario de dependencias](../../development/tantivy-0.27.0-dependency-review.json) · [Release Tantivy 0.27.0](https://github.com/quickwit-oss/tantivy/releases/tag/0.27.0) · [Features LZ4](https://docs.rs/crate/lz4_flex/0.14.2/features)
