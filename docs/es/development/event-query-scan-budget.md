# Plazo de escaneo de la consulta estructurada

[English](../../development/event-query-scan-budget.md)

El escaneo local conserva su plazo de dos segundos. `time_limit` indica que
la petición se detuvo antes de establecer la cobertura. La descripción de la
herramienta pide al modelo acotar la ventana, fuente o predicados y repetir.

El lector directo en build de release se probó con el caso sintético sellado
de 80.000 fuentes CloudTrail, en cuatro CPU lógicas. Se ejecutaron ventanas de
una hora, un día y siete días, buscando un valor presente y otro ausente. Cada
combinación se repitió tres veces, con autenticación de Parquet y ContentGuard.

| Ventana | Consultas cortadas por tiempo de escaneo | Mediana de extremo a extremo, seis peticiones |
| --- | ---: | ---: |
| 1 hora | 0/6 | 1,01 s |
| 1 día | 6/6 | 2,34 s |
| 7 días | 6/6 | 2,34 s |

La primera llamada de una hora tardó 9,52 s incluyendo la autenticación inicial
del catálogo del caso. El plazo de escaneo empieza después de esa comprobación.
Las consultas de uno y siete días inspeccionaron entre 5.700 y 6.600 filas
aproximadamente. El límite de 100.000 filas seguiría impidiendo una búsqueda
exhaustiva de siete días en este caso con un plazo mayor. Son consultas fijas
medidas antes de activar la herramienta para el modelo. Los resultados parciales
de las llamadas del modelo se medirán por separado.

Se propone conservar los dos segundos hasta medir los turnos reales. Primero
mide el filtrado por fuente firmada y por tiempo, y añade poda física por las
columnas verificadas de clasificación. Para primeras y últimas filas, o para
resultados con límite, prueba después a demostrar con mínimos y máximos
verificados que las particiones pendientes no cambiarían el resultado. Si no
se demuestra ese orden o la cobertura, conserva el resultado parcial. Con la
tasa observada, ampliar solo el plazo a ocho segundos permitiría unas
23.000–26.000 filas, antes de cambiar la poda o el coste por fila. Aumentar el
plazo requiere su propia medición y revisión.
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

En las mismas seis sondas con tres repeticiones cada una sobre 80.000 fuentes
sintéticas, las consultas que agotaron el tiempo bajaron de 12 a 6. Las
sondas positivas de uno y siete días devolvieron las diez filas pedidas con
medianas de 0,386 s y 0,390 s, respectivamente, con una coincidencia
adicional observada y `row_limit`. Las seis sondas negativas de uno y siete
días agotaron los dos segundos de escaneo. Un recuento directo de las
entradas sintéticas dio 40.344 registros en un día y 283.824 en siete.

Una build de release aislada con 20 s de escaneo se detuvo por `scan_limit`
en las tres sondas negativas de un día, tras 23.790 filas. La mediana de
tiempo de pared fue de 8,43 s, con un rango de 8,30–15,77 s, incluido el
trabajo del catálogo. El techo de escaneo de 128 MiB seguía activo. Subir
el plazo por sí solo resulta insuficiente para esa consulta.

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

Se repitieron las consultas en modo release sobre el caso sintético sellado
de CloudTrail con 80.000 fuentes. Cada celda representa tres repeticiones.
Las sondas positivas devolvieron diez filas y observaron una coincidencia
adicional, señalada como límite de filas.

| Ventana | Mediana de la positiva, con el valor por defecto | Mediana de la negativa, con el valor por defecto | Resultado negativo |
| --- | ---: | ---: | --- |
| 1 hora | 0,376 s | 1,080 s | Completo |
| 1 día | 0,388 s | 2,341 s | Límite de tiempo |
| 7 días | 0,394 s | 2,349 s | Límite de tiempo |

La primera consulta positiva tardó 8,30 s incluida la autenticación inicial
del catálogo. Las pruebas aisladas de 10 s y 30 s con el techo de bytes
vigente se detuvieron cerca de 23.905 filas en las sondas negativas de uno y
siete días, en 8,55–8,88 s. Un ensayo aparte de 30 s y 256 MiB seguía parcial
tras 34.866 filas de un día y 47.936 de siete días. El corpus contiene
40.344 y 283.824 filas en esas ventanas, respectivamente.

Se mantienen los límites actuales. Las consultas amplias medidas necesitan
poder excluir filas mediante el predicado antes de cargar todas las columnas
que se muestran al modelo.

## Clasificación antes de la presentación

Con un índice de páginas autenticado, la consulta puede evaluar categoría,
tipo de evento y resultado en páginas de clasificación acotadas antes de
cargar la columna de texto. Los predicados sobre campos de origen siguen
requiriendo el registro autenticado y su presentación cribada. Si ContentGuard
impide mostrar el valor pedido, la cobertura sigue siendo parcial.

Las mismas 18 consultas por campo de origen, sobre 80.000 fuentes sintéticas,
dieron seis `time_limit`, todos en búsquedas negativas de uno o siete días.
Otras 18 consultas filtraron por clasificación firmada y pidieron el mismo
campo para la presentación. Las positivas devolvieron diez filas y una
coincidencia adicional observada. Las negativas de un día se completaron en
0,729 s de mediana. Las de siete días se detuvieron con `scan_limit` en 0,777 s
de mediana tras 47.870 filas. Se mantienen los límites de 2 s y 128 MiB.
