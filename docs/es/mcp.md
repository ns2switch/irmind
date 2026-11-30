Traducción de docs/mcp.md en el commit e7a0a6258d1b3be709bbb09525556f63447beeb3; si hay diferencias, prevalece la versión en inglés.

# Herramientas MCP locales

[English](../mcp.md)

IRMind v0.8 puede ejecutar servidores de solo lectura por stdio admitidos
explícitamente para casos locales. MCP se inicia desactivado. Los binarios
de Linux x86_64 y arm64 requieren Linux 5.15 o posterior, Landlock ABI 1 y
seccomp. El runtime rechaza el arranque si falla una comprobación nativa.
macOS y Windows pueden verificar exportaciones con recibos de MCP. La
ejecución de servidores en esas plataformas queda como trabajo futuro.

## Capturar el perfil del intérprete

Usa CPython 3.11 o 3.12 instalado por la distribución en
`/usr/bin/python3.11` o `/usr/bin/python3.12`, con su biblioteca de C,
biblioteca estándar y extensión `_ctypes`. El perfil admite las rutas de
paquetes glibc de Debian y distribuciones afines, con una lista cerrada de
bibliotecas. Usa el Python del sistema y el puente de contención incluido en
el binario verificado de IRMind. Los entornos virtuales, los paquetes de
terceros y las extensiones nativas del servidor quedan fuera del perfil.

Ejemplo para CPython 3.12 en Ubuntu 24.04.

```sh
irmind mcp profile --minor 12 \
  --library libc.so.6 --library libm.so.6 --library libz.so.1 \
  --library libexpat.so.1 --library libffi.so.8 --library libgcc_s.so.1 > runtime.json
```

El perfil indica las bibliotecas cuyos bytes exactos abrirá y sellará
IRMind. Si la versión de la distribución también enlaza `libpython`,
añade su nombre con versión mediante otro `--library`. Una biblioteca
ausente o distinta impide el arranque. Revisa el perfil y guárdalo como
`mcp/profiles/<sha256>` dentro del directorio de datos de IRMind, con el
SHA-256 de sus bytes exactos como nombre. Guarda el servidor Python revisado
en `mcp/programs/<sha256>` en ese mismo directorio. El servidor ocupa como
máximo 1 MiB y se entrega como un solo fichero. El runtime cualificado
proporciona `json`, `os` y `sys`. El servidor usa JSON-RPC UTF-8 separado por
LF sobre stdio y la revisión MCP `2025-11-25`.

## Admitir un servidor y llamar a una herramienta

Revisa un fichero JSON de admisión con el
[contrato de MCP](../development/v08-mcp-contract.md). Sus campos `program`,
`runtime` y `policy` contienen el SHA-256 en minúsculas del servidor, el
perfil capturado y el fichero de política de la organización. Cada
herramienta vincula el nombre, la descripción y el esquema cerrado de
entrada. Usa el SHA-256 del descriptor canónico definido en el contrato.
Para la primera proyección, el separador entre el dominio y la lista de
campos es un solo byte NUL.

```text
irmind-mcp-case-row-reference-v1\0source:sha256,row:u64,result:text
```

Usa el código de riesgo 0 para cada herramienta. Ordénalas por nombre y
genera un UUID nuevo. En la terminal local, compara los hashes que muestra
IRMind con los ficheros revisados y escribe el digest solicitado. IRMind
enumera los descriptores exactos bajo la contención nativa antes de guardar
el recibo del analista.

```sh
irmind --policy policy.toml --enable-local-mcp mcp admit revisado.json
irmind --policy policy.toml --enable-local-mcp mcp call ID_CASO SHA256_ADMISION HERRAMIENTA SHA256_FUENTE 0
```

La fuente y la fila deben resolverse en el caso local. El servidor recibe
el hash de la fuente y el índice de fila autorizados. Puede devolver texto
acotado, que revisa ContentGuard antes de mostrarlo o enviarlo al modelo.
La política del caso y la organización deciden si procede la llamada. Para
habilitar la herramienta en la TUI durante la sesión, arráncala con los
mismos argumentos de política y activación. La herramienta no descubre
otros servidores.

Un cambio de programa, runtime capturado o política exige otra admisión.
Usa `irmind mcp retire SHA256_ADMISION MOTIVO` en la terminal local para
retirar una admisión concreta. La verificación y el export V12 conservan
la prueba de las llamadas hechas mientras estaba activa. El destinatario
puede autenticar esas pruebas sin conexión y sin ejecutar el servidor.
