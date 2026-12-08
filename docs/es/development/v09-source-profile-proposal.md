# Propuesta de cobertura de fuentes para v0.9

[English](../../development/v09-source-profile-proposal.md)

Estado. Propuesta de alcance. La admisión, las identidades de mapeo y los
formatos firmados se someten a sus revisiones respectivas.

## Contenedores TAR

Propongo un lector TAR y tar.gz en streaming y acotado, con selección
explícita de miembros. Empieza por ficheros regulares POSIX y un perfil
cerrado de cabeceras. Describe las variantes no admitidas antes de ampliarlo.
Autentica el contenedor e identifica el miembro antes de ingerirlo.
Enumera sin extraer al sistema de ficheros. Reabre el mismo contenedor
autenticado y entrega los miembros seleccionados a los parsers actuales.
Vuelve a comprobar tamaño y SHA-256 entre pasadas y evita que un hash de
miembro sustituya al del contenedor. Un recibo contenedor/miembro o un nuevo
formato de cita necesitan contrato aparte.

Aplica las defensas de ZIP a rutas normalizadas, duplicados sin distinguir
mayúsculas, conflictos con directorios padre, enlaces, ficheros especiales,
datos fuera del tamaño declarado y bombas. No sigas, extraigas ni ingieras
enlaces. Rechaza sustituciones ambiguas de tamaño o ruta, enlaces duros a
ficheros regulares y duplicados ocultos. Cuenta las cabeceras, incluidas las
no seleccionadas. Comprueba los checksums y el CRC de gzip antes de dar el
inventario por completo. Limita la profundidad, expansión de ficheros sparse
y metadatos especiales antes de reservar memoria. Al principio no abras
archivos anidados.

Los límites actuales de ZIP de paquetes son 8.192 entradas, 1 MiB por entrada,
64 MiB totales y una relación 128:1. Conserva los techos de entradas y ratio y
el rechazo de rutas peligrosas. Los límites estrictos de bytes pueden ser el
perfil por defecto. Un tamaño distinto para evidencia grande requiere
revisión propia. Para gzip, comprueba el ratio acumulado y los bytes reales
descomprimidos antes de procesar los miembros. Como TAR normalmente no permite
atribuir bytes comprimidos a un miembro, aplica la cota descomprimida por
miembro y evita presentar un ratio por miembro que no se ha medido.

La primera prueba de cobertura selecciona registros de autenticación, syslog
y web de una colección de prueba y los consulta con parsers existentes,
cotejando los recuentos y citas con una extracción independiente.

## Microsoft Graph y Defender XDR

- Inicio de sesión de Graph. Admite una exportación solo si se reconoce la
  respuesta oficial o el esquema exacto de sign-in, con `createdDateTime`
  convertible a UTC, ID, identidad y campos tipados de `status`. Distingue
  las tablas de operación de Entra y el JSON genérico. Verifica arrays y
  páginas `value` de forma independiente y nunca visites un enlace de
  continuación durante la ingesta local. Mapea identidad, IP de origen,
  aplicación/recurso, tiempo y resultado documentado. Sin `status` válido,
  el resultado es desconocido. El estado de Conditional Access no sustituye
  el resultado global. Cubre preguntas de identidad, origen y cronología.
- Defender XDR. Los decodificadores y mapeos actuales cubren
  `DeviceProcessEvents`, `DeviceNetworkEvents` y `DeviceEvents` etiquetado.
  Cualifica las proyecciones exactas de Advanced Hunting frente a esos perfiles,
  con identidad explícita de tabla y campos discriminantes tipados. Un array
  con `EventID`, `Provider`, `Image` o `DestinationIp` no acredita Defender XDR.
  Las proyecciones incompatibles quedan fuera hasta revisar esquema y mapeo.
- Usa identificadores de proceso efectivos dentro del dispositivo y ámbito de
  creación documentados. Prefiere identidades de versión y clave de inicio
  si vienen. Distingue rutas observadas, hashes, roles de proceso, extremos
  y puertos. DNS exige una acción documentada y sus campos tipados de consulta
  y respuesta. `RemoteUrl` solo no demuestra resolución DNS, transferencia
  ni exfiltración. Conserva procedencia y un resultado sin clasificar para
  acciones desconocidas.

[Esquema sign-in de Graph](https://learn.microsoft.com/en-us/graph/api/resources/signin?view=graph-rest-1.0)
· [DeviceProcessEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
· [DeviceNetworkEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table)
· [DeviceEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceevents-table)

## Datos genéricos estructurados

Aplica el [perfil genérico estructurado](generic-structured-contract.md) después de los detectores nativos. Cubre preguntas literales sobre campos exactos de correo, flujos, indicadores, evaluaciones, vulnerabilidades y movimientos. Los perfiles Graph y Defender aportan roles, resultados y relaciones de procesos específicos del proveedor. TAR entrega los miembros seleccionados a los parsers vigentes y genéricos. AD1 sigue requiriendo extracción externa.

## Imágenes de disco

AD1 sigue fuera de IRMind. Selecciona y extrae con un lector independiente y
conserva los hashes de imagen, miembros y derivados y sus registros de
transformación. Puntúa las preguntas frente a la evidencia original antes
de medir lo que IRMind contesta.

[Flujo de artefactos de Windows](https://github.com/ns2switch/irmind/blob/5f53b9ac0c38781600d0d4b2c6e117d6b9ea0017/docs/es/development/windows-artifact-workflow.md)
