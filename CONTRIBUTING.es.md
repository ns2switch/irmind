Traducción de CONTRIBUTING.md en el commit be4cc93695d2e61f71cec8432376c0821b27fcc6; si hay diferencias, prevalece la versión en inglés.

# Contribuir a IRMind

[English](CONTRIBUTING.md)

Esta guía es para quienes preparan una incidencia o una solicitud de cambios. IRMind está en desarrollo: usa solo datos sintéticos en incidencias, pruebas, ejemplos y revisiones. Nunca adjuntes evidencias reales, credenciales ni datos personales. Informa de problemas según [SECURITY.es.md](SECURITY.es.md), con un caso mínimo sintético.

## Licencia y DCO

Las contribuciones enviadas para su inclusión se ofrecen bajo **MIT OR Apache-2.0**, sin condiciones adicionales, como indica el [README](README.es.md).

Cada commit de una PR debe incluir un tráiler `Signed-off-by` con el nombre y correo de su autor. Este tráiler certifica el [Developer Certificate of Origin 1.1](https://developercertificate.org/). La CI comprueba que el correo coincide con el autor del commit.

```text
Signed-off-by: Tu Nombre <tu@example.com>
```

Usa `git commit -s` al crear un commit y `git commit --amend -s` para corregir el último commit local. Firma todos los commits de una PR. No firmes en nombre de otra persona.

## Antes de abrir una PR

- Respeta la [arquitectura](docs/development/architecture.md) y documenta cualquier comportamiento público nuevo.
- Añade pruebas útiles para cambios de política, custodia, decodificación o conectores. Usa datos sintéticos.
- Abre una sola PR por cambio cuando esté lista para revisar. Describe el cambio, los efectos sobre seguridad, las pruebas ejecutadas y los límites conocidos en la plantilla de PR. Para integrar una PR desde un fork se requiere la aprobación explícita del mantenedor, aunque la CI esté en verde.

Usa el toolchain fijado en `rust-toolchain.toml`, con rustfmt y Clippy, y ten disponibles cargo-nextest, cargo-deny y Python 3. Ejecuta estas comprobaciones desde la raíz del repositorio.

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo nextest run --workspace --all-features --cargo-profile ci --locked
cargo deny check
python3 -B .github/scripts/check_locked_workspaces.py
python3 -B .github/scripts/check_docs.py
```

La comprobación de workspaces resuelve los cuatro grafos de dependencias con lockfile, incluido el fuzzing aislado de EVTX, y comprueba las versiones de los paquetes que se distribuyen.

La documentación inglesa es la fuente de verdad. Si cambias contenido para usuarios, actualiza su traducción española y cita al comienzo el commit de la fuente inglesa.

## Cambios que aceptamos

Aceptamos parsers, conectores de solo lectura, mejoras de accesibilidad y terminal, mejores fixtures sintéticos, documentación y mejoras de rendimiento que conserven la custodia y la verificación. Consulta los [issues para empezar a contribuir](https://github.com/ns2switch/irmind/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22), marcados como `good first issue`. Respeta el [Código de conducta](CODE_OF_CONDUCT.es.md).

No aceptamos cambios que debiliten la política, la cadena de custodia firmada, la verificación TLS o del nombre de host, el aislamiento de secretos ni el guard obligatorio. No envíes registros de incidentes reales, datos personales, claves privadas ni respuestas de servicios en producción. Sigue [SECURITY.es.md](SECURITY.es.md): reproducción sintética y canal privado opcional; nunca publiques datos sensibles.

## Parsers y mapeos

`LogParser` detecta el formato de entrada. Un `SourceDecoder` lo decodifica en registros acotados `SourceRecordV1` con su procedencia y marca de contenido no confiable. Un `SourceMapper` independiente asigna la categoría, el resultado y los roles del esquema común. Usa TOML declarativo para los mapeos que puedan expresarse como tablas. Consulta las guías para [añadir un parser o conector](docs/es/adding-a-module.md) y [añadir un mapeo](docs/es/adding-a-mapping.md).

## Skills y paquetes Sigma

- **Skills.** Propón mejoras de las skills incluidas en `core/` y nuevas skills de la comunidad en `catalog/`, en el repositorio de skills. Indica qué fuentes y mapeos necesita la skill, declara las herramientas mínimas y deja el episodio sintético y sus respuestas esperadas fuera del paquete instalable. Sigue la [guía de escritura de skills](docs/es/writing-a-skill.md) y la [guía de contribución del repositorio de skills](https://github.com/ns2switch/irmind-skills/blob/main/CONTRIBUTING.es.md).
- **Paquetes Sigma.** Propón el paquete en un issue de IRMind con su nombre, versión, licencia, procedencia de las reglas, fuentes objetivo y fixtures sintéticos positivos y negativos. Usa `/sigma inspect` para validar el paquete y ver su manifiesto. Después, importa y ejecuta las reglas en un caso sintético para comprobar la cobertura de campos y los resultados. Para SigmaHQ, indica la URL oficial de la release, su SHA-256 y la atribución DRL 1.1. Mantén las reglas originales en la release oficial. Consulta la [guía de Sigma](docs/es/sigma.md) y el [contrato de paquetes](docs/es/development/sigma-package-installation-contract.md).

## Mediciones locales

Guarda el rendimiento medido y los resultados de pruebas o evaluaciones en la máquina de desarrollo y en informes privados para el mantenedor. Incluye tiempos, memoria, caudal, comparaciones, puntuaciones, bancos y pasadas con modelos. Las notas, issues, PR, commits, comentarios, documentación, changelogs, resúmenes, artefactos y registros de Actions en GitHub pueden describir el comportamiento, los límites de diseño y si una comprobación pasa o falla. Guarda el detalle de diagnóstico en local.
