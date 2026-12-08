# Diagnóstico de almacenamiento para ingestas grandes

[English](../../development/storage-diagnostics.md)

Comando propuesto para v0.8.3. La CLI actual todavía no lo implementa.

```text
irmind --home <DIRECTORIO_DE_DATOS> doctor storage --evidence-scratch <TEMPORAL_EN_EL_VOLUMEN_DE_EVIDENCIAS>
```

Usa el mismo sistema de ficheros y la misma configuración de montaje que
la ingesta real. Elige un directorio temporal controlado por el analista
en el volumen de evidencias, fuera del árbol adquirido. El comando propuesto
crearía un directorio temporal privado en cada ubicación. Rechazaría tipos de
fichero inesperados o ubicaciones inaccesibles, usaría solo bytes sintéticos
propios y limpiaría sus ficheros. No requiere abrir un caso, un modelo ni un
keystore.

Mide 128 escrituras de 16 KiB, la latencia de `fsync` de fichero y directorio,
y la escritura secuencial y relectura de un fichero sintético de 64 MiB.
Muestra mediana y p95 de sincronización, tiempo transcurrido y MB/s decimales
por ubicación. Identifica las lecturas con caché. Los efectos de la caché y
el soporte de sincronización de directorios varían por plataforma. Ejecuta
desde memoria el mismo CloudTrail sintético de 32 MiB descomprimidos con la
admisión gzip y el parser JSON de release. Muestra gzip y JSON por separado
en MB descomprimidos/s, junto con la tasa comprimida. Limita la prueba a dos
minutos e indica qué fase quedó incompleta.

Los umbrales propuestos se deben calibrar en los sistemas soportados. Un
p95 de sincronización por fichero superior a 20 ms o menos de 100 escrituras
pequeñas por segundo aconseja examinar metadatos y sincronización. Una lectura
o escritura secuencial inferior a 50 MB/s aconseja examinar el volumen.
Ingerir 15 MB comprimidos/s con una relación de 12:1 requiere al menos
180 MB descomprimidos/s en todo el procesamiento. Si las fases de CPU
combinadas quedan por debajo, acelerar solo el disco no logrará el objetivo.
Una medición lenta puede tener varias causas. El benchmark por sí solo no
atribuye la demora al EDR, al cifrado ni a la sincronización.

Ubica el directorio de datos de IRMind en disco local, fuera de carpetas
sincronizadas o de red. Compara mediciones con los mismos ficheros y ajustes
antes de atribuir una diferencia al software del equipo. Las exclusiones de
EDR requieren aprobación de seguridad de la organización. Si se aprueban,
limítalas al directorio privado de datos de IRMind. Mantén la cobertura de
EDR para los originales, los ficheros exportados y el binario. IRMind procesa
bytes no fiables de los originales. Excluir el árbol de evidencias ocultaría
actividad en torno a los ficheros que pueden contener contenido hostil.
