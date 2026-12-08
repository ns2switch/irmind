# Ingesta genérica estructurada

[English](../../development/generic-structured-contract.md)

Propuesta para v0.9 junto con la cualificación de perfiles de fuente.
Un parser y una ruta de detección nuevos afectan a la procedencia firmada.
La identidad final del decodificador y los vectores de vínculos y exportación
se someten a aprobación antes de implementar.

## Admisión

Ejecuta primero los detectores de formatos, acompañantes e integridad
vigentes. El lector genérico admite JSON local con objeto, arrays de
objetos en el nivel superior, objetos JSONL y CSV con cabecera única.
Detecta con una muestra acotada y verifica el fichero durante la lectura.
Un perfil declarado puede seleccionar una ruta de envoltura. Si coinciden
varios arrays y falta la selección, conserva el objeto superior como una
fila dentro de los límites. Mantén el ordinal original ante errores y
líneas en blanco omitidas. Usa los registros de custodia vigentes cuando
puedan expresar los resultados y solicita una enmienda si no es posible.

Rechaza excesos de tamaño y profundidad, sin recortar una fila para
convertirla en un registro válido. Acota cada fila al menor valor entre
64 KiB y el límite del lector, profundidad 12, 256 nodos en total y 128
campos por fila. Claves de hasta 128 bytes UTF-8. Rechaza nombres repetidos
en objetos o cabeceras, UTF-8 inválido, codificaciones desconocidas y
errores estructurales de CSV. Cuenta y muestra los fallos de fila
independientes. Un array mal formado sin resincronización posible deja
un fallo explícito de fichero. Conserva los valores de un campo con tipos
mixtos para búsqueda, sin inferir su tipo. Mantén cuotas, identidad y
recomprobación de fuente vigentes.

## Filas y campos inferidos

Cita cada fila admitida por SHA-256 de fuente y ordinal exacto. Ofrece
lectura de registros, búsqueda de texto y predicados literales sobre
valores tipados acotados. El primer perfil no usa recorrido de rutas
arbitrarias, expresiones regulares ni evaluación de expresiones.
Aplica ContentGuard al mostrar campos originales e indica cobertura
parcial cuando corresponda.

Una lista fija recoge nombres exactos de timestamp, ISO 8601 canónico
con zona explícita y epoch con unidad explícita. Admite un epoch sin
unidad solo si la unidad configurada y el rango temporal dejan una
interpretación única. Campos contradictorios, zona ausente o unidades
inconsistentes dejan la fila sin tiempo y disponible en búsqueda.
Muestra el valor original y la inferencia elegida.

Los candidatos a entidad se limitan a campos tipados de IP, usuario,
host, dominio, hash, URL y email. Exige sintaxis exacta e informa sin
atribuir roles. Enlaces y URL son inertes. Valores vacíos, de relleno
de Windows o roles desconocidos quedan ausentes. Separa los candidatos
inferidos de las entidades confirmadas. La forma o el nombre del campo
no determinan propiedad de cuenta, sentido de red o éxito de acceso.
El modelo y la vista indican «estructurado genérico». Categoría y
resultado permanecen desconocidos. Las filas genéricas no aumentan
la cobertura forense categorizada.

## Promoción y aceptación

Un mapeo declarativo posterior puede reproyectar el conjunto de registros
verificado si autentica los mismos registros, ordinales y admisión del
mapeo. La nueva generación debe comprometer la identidad de mapeo y
conservar los vínculos anteriores. La primera versión puede exigir una
nueva ingesta explícita si el modelo firmado vigente no permite esta
promoción de forma segura.

Prueba seis esquemas sintéticos de correo, resúmenes de red, indicadores,
vulnerabilidades, movimientos y resultados de evaluación. Comprueba
coordenadas exactas, consultas, categoría y resultado desconocidos,
candidatos e instantes. Vectores negativos para claves enormes,
anidamiento, duplicados, tipos mixtos y tiempos ambiguos. El benchmark
incluye una fuente estructurada grande y verifica autenticación,
reconstrucción y exportación habituales.

[Ejemplos sintéticos reproducibles](../../development/generic-structured-vectors.json)
