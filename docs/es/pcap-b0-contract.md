# Contrato B0 de PCAP para revisión

[English](../development/pcap-b0-contract.md)

PCAP y PCAPNG de fichero se proponen para una versión de parche. El caso
8 y la exportación V12 conservan sus formatos firmados. B0 contiene el
diseño, las medidas de un prototipo local y vectores sintéticos.

## Admisión, límites y procedencia

- PCAP clásico 2.4 con las dos endianidades y resolución de microsegundos
  o nanosegundos. PCAPNG con SHB, IDB, EPB y SPB. Cada sección aporta
  endianidad y sus propias interfaces. El SPB usa la interfaz cero y
  carece de tiempo. Bloques desconocidos completos se cuentan y se
  omiten. Los secretos de descifrado, el contenido de opciones y los
  bloques de resolución no participan en el análisis.
- Detección por magia, incluida la magia del formato en una muestra
  descomprimida de hasta 64 KiB. La pasada previa de gzip recorre y
  verifica todos los miembros, CRC y longitud, cuenta los bytes y
  conserva el techo de 50 GiB y los límites más estrictos de la
  instancia. Reserva de disco previa, límite de la segunda pasada
  igual a lo medido y nueva comprobación de la identidad y del hash.
  B1 medirá la reserva para paquetes pequeños. Un cambio de cuota o
  reserva requiere aprobación. Un miembro gzip cortado o con CRC
  incorrecto falla, aunque tenga un prefijo decodificable.
- Hasta 1 MiB por bloque o paquete capturado, 256 interfaces por sección,
  256 opciones por descripción, 10 millones de paquetes completos y
  un millón de bloques auxiliares por fichero. Validar todas las
  longitudes antes de leer o reservar. Memoria acotada, una envolvente
  por vez, cancelación y presupuesto existentes. Resolución de
  timestamp decimal o binaria, desplazamiento temporal con signo y aritmética entera
  comprobada. Un tiempo fuera del rango queda ausente y marcado.
  Los timestamps en retroceso se marcan sin reordenar el fichero.
- Un EOF a mitad del último paquete o bloque conserva todos los
  paquetes completos y registra un rechazo de cola. Un encabezado
  inicial incompleto, una longitud interna imposible, un cierre
  contradictorio o una interfaz inexistente son errores estructurales.
  Los errores de E/S, cuotas y cancelación fallan en cerrado. No se
  busca otra cabecera dentro del contenido. Una captura gzip íntegra
  con una cola incompleta en el flujo decodificado sigue la regla
  normal de EOF.
- Una fila por paquete completo, numerada desde cero en orden de
  fichero. El hash abarca el fichero entero, incluidos bloques
  desconocidos y la cola. La cita incluye hash, ordinal y offset de
  la cabecera de paquete o del bloque en capturas sin comprimir. En
  gzip, el offset físico se omite y la vista incluye posición en el
  flujo descomprimido. El cotejo parte del original comprimido.
- La vista de registros muestra interfaz, sección, tiempo y precisión,
  longitudes y metadatos de red que se pudieron validar. Los campos
  ausentes y los motivos de truncamiento son visibles. El payload
  queda en el original, sujeto a la política de evidencia. Sin
  captura en vivo, interfaces de red, privilegios adicionales,
  descifrado ni reensamblado.
- La API actual de registros rechaza ordinales a partir de 100.000.
  Se pide aprobar la lectura de un registro exacto para una fuente PCAP
  o PCAPNG autenticada, limitada a su recuento comprometido y el techo
  del decodificador. Se conservan el alcance del caso, la política y los
  plazos. B1 prueba 99.999, 100.000, el último ordinal y el siguiente.
  Sin esta aprobación, B1 requiere acordar un límite de fuente menor
  o llevar el cambio a un contrato posterior.


## Red y vistas derivadas

- Ethernet con hasta dos etiquetas VLAN, Linux SLL/SLL2, raw
  IPv4/IPv6 y loopback/null. IPv6 admite hasta ocho cabeceras de
  extensión, con avance comprobado. TCP, UDP, ICMP e ICMPv6.
  Identificar fragmentos y sus offsets. Leer puertos solo cuando
  están en el primer fragmento. Los paquetes completos conservan su
  posición y sus metadatos aunque el protocolo no se decodifique.
- El decodificador y el mapeo son independientes. Reutilizar la
  proyección de red y los campos ECS de CommonEvent que usan Zeek y
  Suricata. Los registros siguen en búsqueda, cronología y vecinos,
  con el filtro temporal y el presupuesto de trabajadores existentes.
  Sigma no incluye la nueva clase PCAP en este parche. Se añade la
  detección por magia y una identidad de mapeo propia. La clasificación
  de formatos retirados conserva caso 8 y V12. Si la reutilización
  exige cambiar un binding privado de red, se comparan los cierres
  nativos V2 de los cinco destinos y el mantenedor revisa el cambio
  antes de B1.
- La vista local de flujos agrupa la 5-tupla bidireccional y la pila
  VLAN en una misma fuente, sección e interfaz. El primer sentido
  observado define el sentido de ida. Cierra tras 60 s de inactividad
  o 15 min de duración. Hasta 65.536 flujos activos con tope de 32 MiB.
  Desalojo por último ordinal y clave canónica, con recuento visible.
  Acumula paquetes y bytes originales por sentido, flags TCP y estado
  observado. Los tiempos fuera de orden se marcan. La vista remite a
  sus paquetes originales.
- Metadatos de un único paquete, opcionales y acotados. DNS con
  hasta 16 saltos de compresión, nombres de 253 bytes y 16 respuestas.
  TLS ClientHello completo dentro de un registro y paquete, con
  SNI, hasta ocho ALPN, 64 extensiones y 16 KiB examinados. HTTP/1.x
  en claro y con cabecera completa, hasta 8 KiB examinados y URI de
  hasta 2 KiB. Los metadatos ausentes no eliminan la fila. Todos se
  tratan como contenido no fiable y pasan por ContentGuard.
- El manifiesto de fuente firma el recuento de colas incompletas
  rechazadas. Las filas comprometidas permiten verificar los
  recuentos de paquetes completos, no decodificados, truncados y
  fragmentados. Bloques desconocidos, flujos y desalojos se muestran
  en contadores locales. Si hacen falta como contadores firmados
  separados, el cambio de formato se propone para v0.9.

## Dependencias y medidas

Se propone un lector en Rust seguro, acotado y sin dependencias de
producción nuevas. Limita la gramática y permite conservar los
diagnósticos y la procedencia de la captura. El análisis compara
pcap-parser 0.17.0, pcap-file 2.0.0 y etherparse 0.21.1. Las licencias,
MSRV, cierres, código unsafe y el aviso corregido de etherparse se
detallan en el contrato inglés. [Comparación y fuentes](../development/pcap-b0-contract.md#dependency-decision).

| Prueba release Linux x86-64 | Binario recortado | Mediana de tres |
|---|---:|---:|
| Lector acotado y sonda Ethernet/IPv4/UDP | 349.072 bytes | 0,0752 s |
| pcap-parser con la misma sonda | 356.856 bytes | 0,0488 s |
| pcap-file con la misma sonda | 358.104 bytes | 0,0434 s |
| Lector acotado y etherparse estricto | 376.048 bytes | 0,1726 s |

Los cuatro prototipos produjeron el mismo recuento de 4.653.056
paquetes y suma de puertos sobre 269.877.272 bytes sintéticos.
Rust 1.97.1, ThinLTO y una unidad de generación. La medida cubre el
contenedor PCAP clásico y la lectura de un puerto. B1 medirá el
binario IRMind, RSS máximo y rendimiento de ingesta con gzip,
proyección y Parquet.

## Validación

El [generador](../development/vectors/pcap-b0.py) de biblioteca
estándar reproduce los [vectores](../development/vectors/pcap-b0.json)
de endianidad, tiempo, múltiples interfaces, VLAN, IPv6, DNS, TLS,
HTTP, longitudes no válidas, timestamps fuera de orden y colas
cortadas de captura o de gzip. B1 incorpora fuzzing con
AddressSanitizer al workflow existente y prueba ingesta, citas,
registros en bruto, sello, export V12 y reconstrucción. B2 ensaya y
verifica la distribución antes de solicitar el tag. B3 propone
un caso de estudio sintético.
