# Diagnóstico de almacenamiento para ingestas grandes

[English](../../development/storage-diagnostics.md)

El diagnóstico mide el volumen de datos de IRMind y un directorio temporal
controlado por el analista en el volumen de evidencias. Usa una compilación
de release para hacer las mediciones.

Usa el mismo sistema de ficheros y la misma configuración de montaje que
la ingesta real. Elige un directorio temporal controlado por el analista
en el volumen de evidencias, fuera del árbol adquirido. Ambos directorios
deben existir.

```sh
irmind --home <directorio-de-datos> doctor storage --evidence-scratch <directorio-temporal>
```

IRMind usa directorios temporales privados, escribe solo bytes sintéticos y
elimina sus propios ficheros. No requiere abrir un caso, un modelo ni un keystore.

El comando muestra la mediana y el p95 de la latencia de `fsync` de ficheros
y directorios para 128 escrituras de 16 KiB. También mide la escritura secuencial
y la relectura con caché de un fichero sintético de 64 MiB en MB/s decimales.
Windows solo informa de la sincronización de ficheros. La caché, la compresión y
la deduplicación pueden afectar a las cifras. La prueba de CPU mide por separado
la admisión gzip con CRC y la decodificación JSON desde memoria, con la misma
entrada sintética de CloudTrail de 32 MiB. El comando comprueba el plazo de dos
minutos y Ctrl+C entre operaciones. Si una llamada al sistema operativo se
bloquea al acceder al disco, el diagnóstico solo puede detenerse cuando termine.

Los umbrales son orientativos para los sistemas soportados. Un
p95 de sincronización por fichero superior a 20 ms o menos de 100 escrituras
pequeñas por segundo aconseja examinar metadatos y sincronización. Una lectura
o escritura secuencial inferior a 50 MB/s aconseja examinar el volumen.
Ingerir 15 MB comprimidos/s con una relación de 12:1 requiere al menos
180 MB descomprimidos/s en todo el procesamiento. La prueba de CPU usa un
solo worker. Por debajo de 45 MB descomprimidos/s entre gzip y JSON, incluso
una escala ideal con cuatro workers en la misma máquina se queda corta antes
del mapeo y la escritura. Una medición lenta puede tener varias causas.
El benchmark por sí solo no
atribuye la demora al EDR, al cifrado ni a la sincronización.

Ubica el directorio de datos de IRMind en disco local, fuera de carpetas
sincronizadas o de red. Compara mediciones con los mismos ficheros y ajustes
antes de atribuir una diferencia al software del equipo. Las exclusiones de
EDR requieren aprobación de seguridad de la organización. Si se aprueban,
limítalas al directorio privado de datos de IRMind. Mantén la cobertura de
EDR para los originales, los ficheros exportados y el binario. IRMind procesa
bytes no fiables de los originales. Excluir el árbol de evidencias ocultaría
actividad en torno a los ficheros que pueden contener contenido hostil.
