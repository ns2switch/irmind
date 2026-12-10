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
