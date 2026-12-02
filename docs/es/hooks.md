# Hooks locales en WebAssembly

[English](../hooks.md)

Un hook recibe una petición acotada y devuelve una respuesta. Su módulo se
ejecuta en un proceso aislado en Linux x86-64 o arm64, con el intérprete Wasmi
y las dos importaciones descritas abajo. El paquete se somete a la política
del caso y a su flujo de aprobaciones. Un hook solo puede vetar una
herramienta si el analista lo admitió como obligatorio antes de la ejecución.
Los hooks posteriores observan el resultado final. Un hook de estado
aporta texto plano a un segmento de la barra.

## Compilar las plantillas

Compila desde la raíz con el toolchain fijado por el repositorio. Las dos
plantillas usan la base de WebAssembly sin WASI y carecen de dependencias de
crates.

```sh
rustup target add wasm32v1-none
rustc --edition 2024 --target wasm32v1-none --crate-type cdylib \
  -C opt-level=s -C panic=abort -C link-arg=--strip-all \
  examples/hooks/tool.rs -o tool-hook.wasm
rustc --edition 2024 --target wasm32v1-none --crate-type cdylib \
  -C opt-level=s -C panic=abort -C link-arg=--strip-all \
  examples/hooks/status.rs -o status-hook.wasm
sha256sum tool-hook.wasm status-hook.wasm
```

La primera plantilla permite continuar. La segunda devuelve el aviso
`Local hook ready` para la barra de estado. Revisa el hash del módulo
compilado antes de firmar su admisión. Vuelve a compilar y revisa el nuevo
hash después de cada cambio.

## Admitir y retirar un hook

Abre el caso en Linux y ejecuta `/hooks profile` para ver los hashes del
runtime, la política y la configuración. Pon una copia exacta del módulo
Wasm en `hooks/programs/<SHA-256 del módulo>` dentro del directorio de datos
de IRMind. Usa un archivo regular. IRMind vuelve a comprobar el hash de
los bytes sellados que entrega al auxiliar.

Guarda el manifiesto en JSON. Este ejemplo usa el modo 0, obligatorio
antes de ejecutar `graph_summary`. Sustituye los cuatro hashes y el UUID
por los correspondientes a tu módulo.

```json
{
  "version": 1,
  "id": "00000000-0000-4000-8000-000000000081",
  "program": "SHA256_MODULO",
  "runtime": "SHA256_RUNTIME",
  "configuration": "SHA256_CONFIGURACION_MODO_0",
  "mode": 0,
  "tools": ["graph_summary"],
  "policy": "SHA256_POLITICA",
  "max_input_bytes": 16384,
  "max_output_bytes": 4096,
  "timeout_ms": 1000
}
```

Ejecuta `/hooks admit <manifiesto.json>`, revisa la vista previa y firma la
admisión exacta. El modo 1 da avisos antes de una llamada. El modo 2 observa
su resultado final. Para la plantilla de estado, usa el modo 3, su hash
de configuración y un array `tools` vacío. La proyección de estado contiene
solo los recuentos de llamadas y tokens del modelo. El analista firma la
retirada con `/hooks retire <SHA-256 de admisión>`. Consulta ese hash con
`/hooks list`.

La organización puede reducir el techo predeterminado de 256 evaluaciones
por caso con `max_status_hook_evaluations_per_case` en `policy.toml`.
El valor `0` desactiva la evaluación del hook de estado.

## Recibos y casos concurrentes

Cada instancia del motor comparte cuatro huecos para hooks. Si varios casos
comparten el motor, por ejemplo a través de un servidor, y los cuatro huecos
están ocupados, el siguiente hook no espera. IRMind registra el resultado `4`
(no disponible). Para un hook previo obligatorio, el fallo es siempre cerrado
y bloquea la herramienta. Cada sesión stdio actual de `irmind serve` admite un
caso por proceso, por lo que procesos independientes tienen sus propios huecos.

Si un hook posterior pudo ejecutarse y no se puede registrar su recibo firmado,
IRMind retiene su salida y muestra un aviso de sesión en la conversación y en
`/hooks`. Es un aviso local sin firma. El caso firmado conserva el resultado
final de la herramienta y cada invocación posterior que termine correctamente
recibe su propio recibo.

## Interfaz del módulo

Exporta la memoria lineal como `memory` y la función de entrada
`irmind_run () -> ()`. El módulo `irmind` admite estas dos funciones.

| Función | Comportamiento |
|---|---|
| `read_input(address: i32, capacity: i32) -> i32` | Devuelve la longitud de la petición. La copia entera si la capacidad es positiva y suficiente. |
| `write_output(address: i32, length: i32)` | Copia la única respuesta acotada. Los rangos inválidos y las respuestas duplicadas se rechazan. |

La petición contiene el UUID de invocación, la fase, el identificador de
herramienta admitido, el hash de la acción y los campos que permite la
aplicación. La plantilla copia el UUID a la respuesta. Esta se trata como
texto plano y pasa por las validaciones antes de usarse. El
[contrato de hooks](../development/v08-hook-contract.md) describe los
registros firmados y los límites de la aplicación.

El intérprete rechaza importaciones como `irmind.open_file`, `irmind.socket`
y cualquiera de WASI. El auxiliar comprueba también que el proceso no puede
leer archivos ajenos ni abrir conexiones, antes de validar el módulo. Cada
invocación está sujeta al límite de combustible, de memoria y de tablas del
módulo y al plazo del proceso.

La prueba de distribución usa módulos sintéticos para intentar ambos imports
prohibidos contra el binario instalado en Linux. Desde la raíz del repositorio,
ejecútala con una compilación que incluya hooks.

```sh
python3 -B .github/scripts/smoke_release_hook_worker.py "$(command -v irmind)"
```
