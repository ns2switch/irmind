# Plazo de escaneo de la consulta estructurada

[English](../../development/event-query-scan-budget.md)

El escaneo local conserva su plazo de dos segundos. `time_limit` indica que
la petición se detuvo antes de establecer la cobertura. La descripción de la
herramienta pide al modelo acotar la ventana, fuente o predicados y repetir.

El plazo de escaneo empieza después de autenticar el catálogo. Las consultas amplias requieren poda verificada para acreditar cobertura.

## Repetición con poda verificada

El escáner selecciona particiones y vinculaciones de fuente y decodificador
desde el catálogo firmado. Luego verifica el hash de Parquet antes de leer
las estadísticas del pie. Los límites temporales exactos de los grupos
incluyen el intervalo submicrosegundo completo. Los límites ausentes,
inexactos o con nulos siguen siendo elegibles. Tras observar una coincidencia
adicional más allá del límite de filas, se pueden excluir grupos
estrictamente posteriores al ordenar de menor a mayor y estrictamente
anteriores al ordenar de mayor a menor. Los empates conservan el orden por
hash de fuente y ordinal.

Se mantiene el límite de 2 s mientras se revisa el resultado. Tras reducir
la decodificación evitable, evalúa un valor por defecto de 10 s y un máximo
de 30 s para el escaneo. Mantén los techos de filas y bytes y comprueba la
cobertura tanto con coincidencias como sin ellas antes de adoptar un plazo
mayor.

## Lectura de páginas autenticadas

El escáner verifica el hash de todo el artefacto antes de leer estadísticas
o desplazamientos de página. Conserva los tiempos nulos y los dos
microsegundos de frontera para la comprobación exacta de cada fila. En grupos
anchos puede leer las coordenadas temporales y dividir las filas seleccionadas
en los límites de página de las columnas proyectadas. El cómputo incluye las
páginas comprimidas, las páginas decodificadas y los diccionarios. Cada lectura
sigue limitada a 3 MiB y el escaneo conserva los techos de 128 MiB y 100.000
filas. Si no se puede seleccionar páginas con garantías, se aplica la
lectura acotada por grupo o se devuelve un resultado parcial.

Las consultas amplias pueden seguir siendo parciales. Se conservan los límites de escaneo.

## Clasificación antes de la presentación

Con un índice de páginas autenticado, la consulta puede evaluar categoría,
tipo de evento y resultado en páginas de clasificación acotadas antes de
cargar la columna de texto. Los predicados sobre campos de origen siguen
requiriendo el registro autenticado y su presentación cribada. Si ContentGuard
impide mostrar el valor pedido, la cobertura sigue siendo parcial.
