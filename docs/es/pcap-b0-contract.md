# Contrato B0 de PCAP para revisión

[English](../development/pcap-b0-contract.md)

Este contrato define la ingesta de PCAP y PCAPNG de fichero para el formato
de caso 12 y el contenedor de exportación V12. Usa los registros y la cadena
de evidencia existentes. La fuente de paquetes tiene su propio parser y
mapeo. Un binario anterior que carezca de ellos no puede reproducir la captura.

## Entradas y límites

Se admite PCAP clásico 2.4 en los dos órdenes de bytes, con tiempos en
microsegundos o nanosegundos. La detección usa los cuatro valores mágicos.
Se usan la longitud de captura y el tipo de enlace del fichero. PCAPNG
requiere un bloque Section Header válido. Cada sección determina su
orden de bytes y reinicia la numeración de interfaces. Se admiten los
bloques Interface Description, Enhanced Packet y Simple Packet. Simple
Packet usa la interfaz cero y carece de tiempo. La detección no deduce
el formato del nombre del fichero ni de los ficheros adyacentes.

Se reconoce gzip por su propia magia seguida de la de PCAP o PCAPNG en
una muestra descomprimida de hasta 64 KiB. La pasada previa sigue el
procedimiento de CloudTrail. Recorre todos los miembros en streaming,
verifica el CRC y la longitud, y cuenta los bytes decodificados antes
de normalizar. Tras la normalización vuelve a comprobar identidad y
hash de la fuente. La segunda pasada se detiene si supera el recuento
de bytes de la primera. Se conserva el máximo de 50 GiB descomprimidos
y los límites anteriores de fuente y disco que sean más estrictos.
Antes de la segunda pasada se reserva el espacio que requiere el spool
existente. Se calcula una reserva conservadora para la proyección acotada
del paquete, incluido el tamaño mínimo de su envolvente. Un cambio
del presupuesto del spool requiere aprobación propia. Un miembro
gzip truncado falla en la pasada previa aunque su prefijo decodificado
contenga paquetes completos. Un gzip íntegro cuyo contenido termina
en medio de un paquete sigue la misma regla de cola que una captura
sin comprimir.

Se valida la envolvente completa del registro o bloque antes de usar
los bytes del paquete. En PCAPNG, las longitudes deben estar alineadas,
cumplir los mínimos de su tipo y coincidir con la longitud final.
Se comprueban la longitud capturada, la original declarada y el relleno
dentro del bloque. Los IDs de interfaz se resuelven solo contra las
descripciones comprometidas de la sección actual. Los bloques de
control no admitidos cuya envolvente está completa se omiten. Los
bloques de secretos de descifrado y de resolución de nombres, los
comentarios opcionales, los datos de fabricante desconocidos y el
payload de aplicación no afectan a la proyección. El diseño no incluye
captura en vivo, descifrado, resolución de nombres, reensamblado,
subprocesos del parser ni acceso a red. Los bloques de control desconocidos
se cuentan localmente.

El máximo por bloque o paquete capturado es 1 MiB, con 256 interfaces
por sección y 256 opciones por descripción. Cada fichero admite hasta
10 millones de paquetes completos y 1 millón de bloques auxiliares.
Se aplican los límites de lectura y salida y los puntos de cancelación
existentes. Los límites anteriores siguen aplicándose cuando sean más
estrictos. Se comprueba la aritmética de incrementos y desplazamientos
antes de reservar, convertir o avanzar. Se omiten los cuerpos de bloques
desconocidos con envolvente válida sin retenerlos. Se mantiene en memoria
como máximo un registro acotado.

La opción 9 (if_tsresol) toma por defecto microsegundos decimales.
Se respeta su codificación decimal o binaria y el desplazamiento
if_tsoffset con signo. La aritmética entera es comprobada. Una resolución
no admitida o un tiempo fuera del rango del índice deja el tiempo
marcado como no disponible. Una envolvente de opción mal formada
sigue siendo un error estructural. Los retrocesos de tiempo se marcan
en el orden del fichero. La cronología puede ordenar por tiempo y clave
de cita existentes. Si falta el tiempo, se conserva su ausencia.
Una precisión mayor se reduce a nanosegundos redondeando hacia abajo
la fracción de segundo. Se retienen el tick y la escala originales en
la vista del registro. Una fracción fuera de rango en PCAP clásico
deja el tiempo marcado como no disponible.

Una captura cortada en el EOF físico conserva todos los paquetes
completos hasta el último límite verificado. Un bloque o registro
terminal incompleto y no vacío cuenta como un rechazo, con un aviso
de cola incompleta acotado. Un EOF limpio en un límite de registro
no genera ese aviso. Una cabecera global o un primer Section Header
Block truncados son inadmisibles. Una longitud completa inválida,
una longitud final distinta, una interfaz desconocida o un encuadre
contradictorio son errores estructurales. Si el límite entre elementos
no es fiable, se rechaza la fuente. Una envolvente autenticada con
semántica de paquete no admitida queda como registro legible sin
categoría. Nunca se buscan valores mágicos ni puntos de resincronización
dentro del payload. Un error de E/S, un límite de recursos superado o
la cancelación se distinguen de una cola corta y no autorizan conservar
una fuente parcial.

El hash ordinario de la fuente y la verificación existente abarcan toda
la entrada, incluidos la cola cortada y los bloques auxiliares. Las
capturas independientes e importadas pasan por la admisión de ficheros
y el pipeline de evidencia aislado cuando procede. Se conservan la
política de rutas y las restricciones del entorno.

## Vista de registro y cita

Cada paquete completo es un registro de fuente en el orden del fichero.
El índice cuenta desde cero los registros y bloques de paquete de toda
la entrada. Los bloques de control y la cola cortada no consumen
índices. La referencia incluye el SHA-256 de la fuente original,
el índice de paquete y el offset físico de su cabecera de registro o
de bloque. Se mide desde el comienzo de la fuente admitida **sin
comprimir**, antes de la cabecera del paquete. En gzip se omite el
offset físico del original. La vista acotada lleva por separado el
offset en el flujo decodificado y el ordinal. La verificación usa el
hash del original comprimido y una decodificación acotada para recuperar
la posición. El ID de interfaz, el ordinal de sección, el tiempo y su
precisión, el tipo de enlace y las longitudes original y capturada son
legibles aunque el transporte quede sin categoría.

El índice ordinario de registros originales conserva un objeto JSON
acotado con metadatos de paquete y observaciones de validación. Usa
los campos de source-record y CommonEvent existentes. Un identificador
y versión nativos, por ejemplo `parser-pcap` / `pcap-source-v1`,
identifican la clase de fuente y conservan la codificación de caso,
registro y exportación. Un mapeo identificado por separado proyecta
las categorías de red existentes, las IP de origen y destino, el
transporte y los puertos cuando se observan. Se distinguen los roles
de emisor y receptor. Una IP o puerto por sí solos no establecen
resultado, proceso, usuario, propietario del host ni servicio.

Se admiten Ethernet con una pila VLAN acotada, raw IPv4/IPv6, Linux
cooked v1/v2 y loopback/null. Para IP validado, se recorren las
cabeceras IPv4 o IPv6 con límites y se registra su versión literal y
el transporte final cuando está presente. Los puertos TCP o UDP se
leen solo del primer fragmento cuando están disponibles, incluido el
caso de la cabecera de fragmentación IPv6. Se recorren hasta ocho
cabeceras de extensión IPv6 con longitudes comprobadas. Se reconocen
los TPID VLAN `0x8100` (802.1Q), `0x88A8` (802.1ad) y el antiguo
`0x9100`, con un máximo de dos etiquetas. Una tercera etiqueta deja el
paquete sin clasificar con el aviso `vlan-limit`. Un EtherType no
admitido lo deja sin clasificar con el aviso `unsupported-ethertype`
(«EtherType no admitido»). En ambos casos el registro conserva las
longitudes observadas y los identificadores VLAN ya decodificados.
Estos avisos del paquete no invalidan la estructura de la captura.
Solo se registran tipo y código de ICMP e ICMPv6 con la
cabecera completa. Se señala cada fragmento y su offset, sin
reensamblarlo. Los tipos de enlace no admitidos y las capturas
truncadas por snaplen se conservan como paquetes sin categoría con
sus longitudes observadas. Una longitud original mayor que la capturada
indica un recorte al capturar el paquete. En rutas o túneles se examina
solo la capa externa validada. Se usa el registro versionado de tipos
de enlace de IANA.

`raw records` muestra los mismos metadatos acotados del paquete
exacto citado, con su offset y los motivos de capas ausentes o de
recorte por snaplen. La vista es legible sin volcado hexadecimal.
La vista que recibe el modelo excluye por defecto payload, comentarios
opcionales, material de claves y texto de usuario decodificado. B1
depende del arreglo general de v0.8.1 para raw records. Las dos vistas
y las consultas delegadas comprueban el ordinal contra el recuento
comprometido de la fuente autenticada y resuelven la fila exacta.
Se mantienen la lectura de un solo registro, la política de adquisición,
el alcance del caso y los plazos. B1 prueba 99.999, 100.000, el último
ordinal admitido y el primero fuera de rango con la regla común para
las restantes fuentes de fichero.

Los bytes originales siguen sujetos a la política normal de evidencia.
El registro del decodificador y la muestra de bytes mágicos son los
cambios necesarios en detección. El clasificador de formatos retirados
conserva caso 12 y V12. PCAP tiene identidad de mapeo propia. Si para
reutilizar código hay que cambiar un binding privado de red, se comparan
los cierres nativos V2 afectados de los cinco destinos y el mantenedor
revisa el cambio de identidad antes de B1. Reusar el contrato público
de red conserva el esquema CommonEvent.

Búsqueda, cronología, sello, reconstrucción y exportación V12 conservan
la trazabilidad por hash de fuente e índice. Un receptor sin soporte
recibe el error explícito de capacidad de decodificador o mapeo exacto
que se usa para cualquier fuente nueva.

### Enmienda aprobada · ARP sobre Ethernet

El EtherType `0x0806` sobre Ethernet (incluidas las etiquetas VLAN
admitidas) se clasifica como ARP solo si el tipo de hardware es 1, el
tipo de protocolo es `0x0800`, las longitudes de dirección de hardware
y de protocolo son 6 y 4, y la operación es 1 (petición) o 2 (respuesta).
Se exige el mensaje ARP completo de 28 bytes antes de proyectar ninguna
dirección. Se ignora el relleno final de Ethernet. Se conservan la
operación y las direcciones IPv4 y MAC de los campos ARP de emisor y
destino, con roles separados. Las direcciones a cero siguen siendo
legibles como marcadores, sin indexarlas como entidades. Son afirmaciones
de una trama no fiable y no establecen la propiedad de un equipo, la
asociación entre dirección y equipo ni el éxito del intercambio.

Se marca como sondeo una petición de difusión con IPv4 de emisor a cero
y IPv4 de destino distinta de cero. Se marca como respuesta gratuita una
respuesta de difusión con la misma IPv4 no nula en emisor y destino. La
marca describe la forma del paquete y no establece que haya suplantación
ni si existió una petición anterior. En otras tramas ambas marcas son falsas.

Un enlace, tipo de hardware, tipo de protocolo u operación de ARP no
admitidos dejan el paquete sin clasificar con `arp-unsupported-link-type`,
`arp-unsupported-hardware`, `arp-unsupported-protocol` o
`arp-unsupported-operation`, respectivamente. Si faltan bytes o las
longitudes de las direcciones son incorrectas, se usa `arp-invalid-length`.
El paquete sin clasificar conserva su ordinal, offset y longitudes observadas.
Estos avisos no invalidan la estructura de la captura. LLDP e IGMP quedan
fuera de alcance. Las observaciones se codifican con el registro de fuente,
el caso 12 y la exportación V12 existentes, sin campos firmados nuevos.
B1 prueba la enmienda aprobada con sus seis vectores sintéticos. [RFC 826](https://www.rfc-editor.org/rfc/rfc826.html)
· [RFC 5227](https://www.rfc-editor.org/rfc/rfc5227.html).

## Vistas de flujos y aplicación

Se reutilizan la proyección de red y los campos ECS de CommonEvent
que usan Zeek y Suricata. El binding de PCAP es una clase de fuente
propia de esa familia de mapeo. Sigma no incorpora PCAP en este parche.
Los registros siguen disponibles en las herramientas de evidencia con
los filtros temporales y presupuestos de trabajadores existentes.

Una vista de flujos local, opcional y determinista agrupa las filas
admitidas por protocolo, par ordenado de endpoints (IP y puerto) y
pila VLAN. Opera en una fuente, sección e interfaz. El primer sentido
observado fija ida y vuelta. Un flujo cierra a los 60 segundos de
inactividad o 15 minutos de duración. La tabla admite hasta 16.384
flujos activos. La tabla y la entrada ordenada de paquetes comparten
un límite lógico de 32 MiB. Al agotarse, se desaloja la entrada con
la observación más antigua y se usa la clave canónica en caso de empate. Se cuentan y muestran los desalojos.
Solo entran tuplas completas con tiempo. Un retroceso mantiene el
orden del fichero y marca la fila. El tiempo de última observación
del flujo es monótono. Los contadores usan los tamaños originales
observados y distinguen FIN, RST y estado TCP incompleto o desconocido.
La vista, calculada a petición sobre filas autenticadas, remite a
sus paquetes de origen. Se cuentan por separado los bytes en red y los
bytes de datos de transporte en cada sentido. La longitud ausente queda
como desconocida. Las posibles retransmisiones se cuentan por separado
y pueden inflar el volumen observado. Solo se identifica al iniciador
si la apertura de la conexión queda acreditada en la captura.

Los casos de captura guardan los totales al importar en el pie del Parquet autenticado
de eventos comunes. La entrada firmada del artefacto identifica la receta
y la verificación con originales reconstruye el pie. Los casos estándar
conservan el formato 12. Crea un caso con `case new --capture` o activa
los totales en el formulario de caso nuevo para usar el formato 13. El
contenedor de exportación sigue siendo V12. IRMind v0.8.15 no puede verificar
estos casos ni sus exports. Las capturas antiguas mantienen la lectura
acotada de paquetes.

Los totales conservan ambos extremos, el protocolo, las VLAN, la fuente,
la sección, la interfaz y la hora UTC. Incluyen paquetes capturados, bytes
en red, bytes de transporte conocidos y citas. Las coincidencias de
secuencia y longitud en un historial acotado señalan posibles retransmisiones
dentro de cada grupo. Si se agota el espacio, «otros» conserva los paquetes y
bytes de las conversaciones omitidas. En ese caso, el desglose por equipo
es parcial. Una consulta que corta un grupo es parcial, salvo que su primera
y última observación queden dentro del intervalo.
Los nombres DNS que se guardan pasan individualmente por ContentGuard.
Los resultados siguen pasando por el filtro habitual. Los nombres DNS que no
se conservan se cuentan por separado.

La consulta indica qué rangos internos ha usado y distingue tráfico
saliente, entrante, interno, externo e indeterminado. El tráfico local,
multicast y de difusión se cuenta aparte. ARP e ICMP reconocidos quedan
fuera de las conversaciones TCP/UDP. Se puede agrupar el volumen
saliente por emisor interno, destino externo o tramo de tiempo.
El resumen cita los paquetes y marca los totales parciales. La captura
cubre solo los paquetes observados. Un volumen alto señala tráfico
que conviene investigar.

Los campos de aplicación son opcionales, acotados y de un solo paquete.
DNS se lee en el puerto 53 de TCP o UDP y admite hasta 16 saltos de compresión, nombres de 253 bytes y 16
respuestas. Expone nombre de consulta, tipo, rcode y respuestas
acotadas. Un ClientHello TLS completo dentro de un registro y paquete
permite exponer SNI y hasta ocho valores ALPN, con 64 extensiones y
16 KiB examinados como máximo. Una petición HTTP/1.x completa en
claro dentro de un paquete permite exponer Host, método y URI, con
8 KiB examinados y una URI de hasta 2 KiB. Ante longitudes mal
formadas o mensajes de aplicación incompletos se omiten esos campos
y el paquete sigue accesible. Todos los valores se tratan como
contenido no fiable y pasan por ContentGuard. B1 puede omitir familias
de estos metadatos que no cumplan los límites y pruebas acordados.

El resultado por fichero conserva su sobre firmado. SourceManifestV2
compromete los rechazos de registros incompletos y sus diagnósticos
acotados. El conjunto de registros existente compromete el número de
paquetes completos y sus indicadores de decodificación, truncamiento
y fragmentación. La verificación puede recalcular esos contadores
sobre los datos admitidos. El resumen local también cuenta bloques
de control desconocidos, flujos y desalojos. Esos tres recuentos se
derivan localmente sin nuevos campos escalares firmados. Para contar
los bloques desconocidos de forma independiente, inspecciona el
original. Los contadores de volumen guardados al importar quedan cubiertos por el
hash firmado del artefacto.

### Volumen y sentido

Por sentido se cuentan por separado los paquetes, su longitud original y
los bytes de transporte cuya longitud se pudo validar. La longitud de datos
desconocida no equivale a cero. Las posibles retransmisiones TCP se señalan
por número de secuencia y longitud en el mismo sentido, sin reensamblar.
Solo se atribuye el inicio si la captura muestra una apertura coherente.
Se citan paquetes para la primera y última hora, la duración y cualquier
dominio asociado por DNS o SNI. La asociación no acredita quién controla la IP.
En HTTP se quitan la consulta y el fragmento de la URL. La versión TLS
observada en ClientHello es la ofrecida por el cliente.

La red interna usa por defecto los rangos privados de IPv4 y las direcciones
locales únicas de IPv6. La consulta puede sustituirlos por CIDR y la respuesta
dice cuáles se usaron. Se distingue tráfico saliente, entrante, interno,
externo y de sentido indeterminado. Multicast, difusión y tráfico local
quedan aparte. Se puede desglosar la salida por equipo, destino, asimetría y
tramo de tiempo. DNS e ICMP tienen su propio volumen. Por dominio observado
se cuentan las preguntas DNS y la longitud de los nombres consultados.

Las sumas de enteros se comprueban y se marcan parciales si se agota un
límite. Solo cubren paquetes capturados en el intervalo. Las retransmisiones
pueden inflar cifras. Un proxy, túnel o traducción de direcciones puede
ocultar los extremos originales. Un volumen alto señala tráfico para revisar.

## Resumen de ingesta y recuperación

El resumen que ve el analista muestra todos los paquetes completos,
los decodificados y no decodificados, los truncados y los registros
incompletos descartados, con motivos acotados. Un paquete no decodificado
conserva ordinal, metadatos y cita. El resumen distingue los paquetes
recortados en la captura de un registro incompleto descartado al
final del fichero. Los bloques de control desconocidos y los desalojos
de flujo tienen contadores propios. Si un daño estructural, un fallo
de integridad o un límite de recursos impiden admitir la fuente, el
resultado por fichero indica el motivo. Ningún descarte es silencioso.

Se admiten hasta 10 millones de paquetes. Un paquete completo adicional
produce un error fijo con instrucciones.

> La captura supera los 10.000.000 de paquetes. Usa editcap -c 10000000
> para dividirla en derivados e ingiere las partes. La captura original
> queda intacta.

Conserva el original adquirido y su SHA-256. En un directorio de
salida separado, ejecuta `editcap -c 10000000 original.pcapng parts.pcapng`
para generar ficheros numerados. Para un gzip que supere la comprobación
de integridad, descomprime un derivado de trabajo antes de dividirlo.
Registra en las notas de adquisición el SHA-256 de cada parte y del
original, el comando y el orden de las partes. Ingiere cada parte
como fuente y anota el hash del original y de cada parte admitida
en la metodología firmada por el analista, con el texto existente
del informe. Las citas identifican el hash de la parte y el ordinal
del paquete. Conserva las notas con el original para que quien verifica
pueda repetir la división. [Manual de editcap](https://www.wireshark.org/docs/man-pages/editcap.html).

Si la pasada previa de gzip rechaza un miembro truncado, conserva el
gzip original y su hash. Para recuperar un prefijo fuera de IRMind,
guarda en un directorio separado la salida de
`gzip -dc -- original.pcapng.gz > recovered.pcapng`. Registra el código
de salida distinto de cero y el aviso del descompresor como constancia
del daño. Comprueba el encuadre de la captura recuperada. Ingiere
solo un derivado con cabecera válida y paquetes completos hasta un
límite verificado. Un último paquete cortado sigue la regla de cola
de la captura sin comprimir. Los datos emitidos antes del error no
tienen garantía de CRC de extremo a extremo para el miembro dañado.
Calcula el hash del derivado y documenta su relación con el original
y el comando de recuperación en las notas de adquisición y en la
metodología firmada por el analista. [Manual de GNU gzip](https://www.gnu.org/software/gzip/manual/gzip.html).

## Decisión de dependencias

Se recomienda un decodificador local en Rust con la E/S comprobada,
los límites de fuente, el hashing y las conversiones de bytes
estándar que ya se usan. B1 no añade dependencias de producción.
El subconjunto de bloques y capas de enlace es finito y admite
validación estructural antes de inspeccionarlo. El encuadre se
separa de la proyección de enlace y transporte, con vectores
independientes. La comparación sirve si B1 necesita admitir un
subconjunto más amplio.

| Opción | Dependencias e implicaciones de la revisión |
|---|---|
| Lector pequeño y acotado en el pipeline Rust existente | Sin dependencias nuevas. Presupuestos fijos de bloques y paquetes y distinción entre EOF limpio, envolvente terminal incompleta y error estructural. IRMind mantiene la gramática limitada y prueba las fronteras de longitud, orden de bytes y tiempos. |
| [pcap-parser 0.17.0](https://docs.rs/crate/pcap-parser/0.17.0/source/Cargo.toml) | MIT OR Apache-2.0. API en streaming sin features predeterminadas y Rust 1.65. El prototipo resuelve circular, nom, memchr y rusticata-macros. El crate y circular usan código unsafe. Sigue requiriendo los límites de IRMind, la clasificación de EOF, la proyección de enlace y transporte, y una revisión de dependencias y avisos antes de adoptar. |
| [pcap-file 2.0.0](https://docs.rs/crate/pcap-file/2.0.0/source/Cargo.toml) | MIT. El manifiesto examinado no declara MSRV. El prototipo incluye byteorder_slice, byteorder, thiserror y dos generaciones de syn vía macros procedimentales. El búfer de lectura usa código unsafe. Sigue requiriendo los límites comprobados, las reglas de evidencia original y la revisión de dependencias de distribución. |
| [etherparse 0.21.1](https://docs.rs/crate/etherparse/0.21.1/source/Cargo.toml) con el lector propuesto | MIT OR Apache-2.0, Rust 1.83 y solo arrayvec con las features predeterminadas deshabilitadas. Usa unsafe internamente y no interpreta el contenedor. La versión 0.21.1 corrige [RUSTSEC-2026-0596](https://rustsec.org/advisories/RUSTSEC-2026-0596.html). |
| Binding de captura en vivo libpcap/Npcap | Queda fuera del alcance de ficheros y cambia los requisitos nativos de despliegue. |

El 2026-12-05 estaban disponibles las fuentes de las versiones
fijadas de pcap-parser y pcap-file. pcap-file tiene una línea 3.x.
El lector usa Rust seguro y no añade dependencias de producción.
Adoptar otro lector exigiría revisar sus dependencias resueltas,
avisos de seguridad y licencias.

Las referencias de formato son borradores del IETF con revisiones
fijadas. [PCAP clásico](https://datatracker.ietf.org/doc/html/draft-ietf-opsawg-pcap-09),
[PCAPNG](https://datatracker.ietf.org/doc/html/draft-ietf-opsawg-pcapng-06)
y [tipos de enlace](https://datatracker.ietf.org/doc/html/draft-ietf-opsawg-pcaplinktype-18).

## Comprobaciones de aceptación de B1

- Ejecutar los [vectores sintéticos](../development/vectors/pcap-b0.json)
  con un decodificador en streaming acotado, incluidas lecturas
  divididas, tiempos precisos, registros no admitidos, capturas
  cortadas y con corrupción estructural. Validar el contrato del
  decodificador y la semántica cuando falla la propia lectura.
- Comprobar que se emite cada paquete completo una sola vez y en el
  orden de origen. Comparar el índice, las vistas de metadatos y
  las citas en los cinco destinos. Un resultado temporal recuperable
  no debe ocultar un fallo de infraestructura o estructural.
- Probar captura admitida, consulta, raw records legible, sello,
  exportación V12 verificada y reconstrucción exacta. Conservar los
  vectores de formato de fuente y exportación V12 y comparar los
  cinco manifiestos de distribución. Probar el nuevo mapeo separado
  de las identidades nativas existentes.
- Usar el workflow de fuzzing existente con AddressSanitizer sobre el
  contenedor y las capas, incluidos bloques desconocidos, cortes y
  descompresión.
- En B2, ensayar y verificar instaladores, publicación, reproducibilidad
  y procedencia antes del tag. B3 propone un caso de estudio sintético
  después de B2.

Regenera los vectores con `python3 -B docs/development/vectors/pcap-b0.py`.
El generador produce entradas de prueba y observaciones esperadas.
La decodificación y la ingesta corresponden a B1.

## Verificación de espacio de B1

La admisión lee la captura en streaming sin crear un spool de filas.
Valida la estructura de la captura y los tráileres de gzip. Mide los
techos de bytes descomprimidos y paquetes y estima cuánto ocupan los
metadatos proyectados. La ingesta aplica esos techos al decodificar y
comprueba el hash de los bytes usados para publicar los Parquet.

La reserva usa el tamaño acotado de las filas proyectadas más 64 MiB de
sobrecoste. La estimación por paquete incluye los nombres y respuestas
DNS expandidos, los campos HTTP seleccionados y los del saludo TLS.
La adquisición actual contabiliza las copias del original. Comprueba
la estimación y el pico observado por separado con el binario completo
de release en un caso aislado. Guarda las medidas en el informe privado.

## Propuesta de flujo de análisis

La [guía de revisión de transferencias](../development/network-transfer-review.md)
relaciona el volumen de red con eventos del equipo y de CloudTrail.
