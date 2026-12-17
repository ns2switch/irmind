# Contrato de ContentGuard v2 · propuesta para v0.8.5

[English](../../development/contentguard-v2-contract.md)

Requiere revisión antes de implementar. Sustituye la presentación de evidencia
por ContentGuard y mantiene el fallo cerrado y la política independiente de
herramientas. Usa la huella y los tipos de auditoría existentes de
`GuardActivated`, el caso 8 y la exportación V12. Vincula reglas, límites y tablas
de interpretación a una nueva huella y conserva las huellas ya registradas.
No modifica los originales, filas mapeadas ni compromisos firmados de evidencia.
Se mantiene V1 para contextos sin estructura hasta que el adaptador V2
correspondiente pase sus pruebas.

## Entrada, coordenadas y salida

El adaptador autentica la evidencia y aporta la cita
`(source_sha256, record_index)`, la identidad del parser y esquema, y la posición
estructural. Un nombre, etiqueta, URL incrustada o valor jamás autentica su
propio esquema. El modelo recibe la coordenada verificada fuera del texto de
la evidencia. Los valores visibles, incluidos identificadores intactos y rutas
de esquema, permanecen en el bloque `UNTRUSTED_<nonce>`. Se mantienen la
admisión de herramientas, la autorización de salida de datos, los permisos, el
acceso autenticado del analista y la comprobación de citas. La salida del
guard no adquiere autoridad ni se puede ejecutar por ser salida del guard.

Sustituye el tramo mínimo inseguro por `[REDACTED_rNN]`, con identificadores
`r00`, `r01`, etc., asignados por orden recorrido de campo y luego de bytes.
Modelo y analista ven el mismo aviso con referencia canónica al campo, regla
fija y rango semiabierto `[inicio,fin)` de bytes UTF-8 del original. La TUI o
el navegador renderizan la evidencia como texto escapado. Normalizar para
inspeccionar y escapar para renderizar no altera los valores de evidencia.
El valor problemático queda fuera del aviso, la petición al modelo y el log
de diagnóstico. Una vista local solo para el analista resuelve la cita comprobando fuente y
ordinal y muestra el campo original como texto escapado, sujeto a las reglas
actuales del caso y de lectura de originales. El modelo sigue recibiendo la
vista filtrada. El analista también puede verificar e inspeccionar fuera de
IRMind la fuente autorizada. Si el original no está disponible, se muestra el
motivo y se conserva la cita. Solo se emite la información de auditoría que
cabe en salidas filtradas o avisos que ya existen. No se añaden campos ni
tipos firmados.

Usa referencias al estilo JSON y ordinales desde cero. Muestra los componentes
conocidos literalmente. Identifica los nombres inseguros por su ordinal en
el objeto autenticado, sin repetirlos. La localización adicional del XML es de
presentación (ordinal de nodo y `text`, `comment`, `cdata` u ordinal de atributo).
Los rangos se refieren al escalar JSON original tras decodificar sus escapes de
cadena o al nombre original de campo. Ausencias, desbordamientos y valores no
disponibles se indican con estado y cita, sin parecer valores vacíos o campos
inexistentes. Una fila sin estructura interpretable lleva diagnóstico fijo y
cita. El fallo cerrado en ese caso es un requisito del contrato: sin un mapa
fiable de tramos sería inseguro presentar bytes arbitrarios.

## Identificadores reconocidos y reglas de enmascaramiento

Valida el valor completo frente al tipo autenticado del campo. En texto sin
tipo, solo pueden considerarse tokens completos y claramente delimitados,
sin reconocer prefijos ni subcadenas de valores arbitrarios. El identificador
reconocido exime su token exacto del enmascaramiento de datos personales. Se
mantienen las comprobaciones de instrucciones hostiles, secretos, salida y
alcance. Conserva su grafía. Las cuentas AWS y los eventos numéricos requieren
procedencia del esquema; un número en prosa nunca exime un teléfono o secreto.

| Valor o regla actual | Tratamiento en evidencia enviada al modelo |
| --- | --- |
| GUID | Valida 8-4-4-4-12 caracteres ASCII hexadecimales con llaves opcionales emparejadas. Conserva las cifras. |
| SID | Valida el SID completo y cada componente decimal acotado. |
| Hash | Anchura de digest admitida y hexadecimal exacto en campos autenticados de hash. Prevalece la detección de secretos. |
| ARN | Valida la estructura ARN, acotada y sin controles, con recurso no vacío. Aplica al recurso los controles de instrucciones y secretos. |
| ID de evento y número de cuenta cloud | Valida tipo y rango o anchura documentados por el parser o esquema firmado. En esquemas numéricos exige decimal canónico no negativo. |
| IP | Valida el token IPv4 o IPv6 entero, de sintaxis normal y sin sufijo. Conserva la grafía; solo la comparación canonicaliza. |
| `email` | Conserva el enmascaramiento visible del correo en texto libre enviado al modelo. También se enmascaran las cuentas con forma de correo en esta propuesta. El analista puede consultar el original. |
| `phone` | Detectar teléfonos internacionales en texto libre puede ser útil para privacidad. Aplicarlo a cifras de fechas, GUID, IP, SID y cuentas distorsiona la evidencia. Conserva la detección en texto sin clasificar y exime solo los tokens validados. Indica cualquier cambio. |
| `secret`, `private_key` | Conserva ambas protecciones y señala sus tramos sin exponer los bytes originales. Las credenciales pueden seguir siendo utilizables. |
| `terminal-control`, `hidden-html`, `encoded-blob`, `instruction-in-evidence`, `instruction-in-json` | Protegen la presentación y la frontera de instrucciones. Conserva la detección y sanea con tramos o diagnósticos explícitos. |

## XML y atribución de tramos

Solo se clasifican como esquema los campos XML autenticados con fragmentos
XML estrictos y completos. Analiza con límites y posiciones de bytes. El XML
es inerte. Nunca resuelve URI, descarga esquemas, abre entidades externas ni
ejecuta argumentos. Rechaza DTD y entidades generales o externas. Admite las
referencias predefinidas y numéricas con mapeo UTF-8 comprobado.

Reconoce `xmlns` y las declaraciones de namespace por estructura. Reconoce
`xsi:schemaLocation` solo cuando `xsi` se resuelve al namespace de instancias de
XML Schema. Acepta una secuencia acotada de pares de URI de namespace y
localización. Valida su sintaxis sin E/S. Exime esos tramos solo de la regla
heurística de URL. Comprueba en todo el nombre y valor las demás reglas,
incluidas instrucciones decodificadas o repartidas entre nodos vecinos. Una
declaración en texto JSON, un prefijo `schemaLocation` falso, una URI mal
formada o una URL en un comentario o argumento carecen de exención. Presenta
la URI de esquema como dato tipado escapado sin enlace navegable. Aplica las
otras comprobaciones de instrucciones al texto de la URI decodificado por XML
y con una sola decodificación porcentual acotada. Los escapes URI inválidos
impiden atribuir el tramo al esquema.

En los márgenes de un documento XML autenticado, conserva los espacios en blanco de XML anteriores y posteriores a la raíz, incluidos CRLF. Muéstralos escapados en la cadena JSON. Conserva un único BOM UTF-8 al comienzo del documento XML. Dentro de un elemento con hijos y sin texto significativo, trata la sangría compuesta de CR, LF, CRLF, tabuladores y espacios como formato XML. Dentro de Arguments o sus descendientes, en texto mixto, atributos, comentarios, CDATA y elementos que conservan el espacio XML, aplica el cribado normal. ESC se criba siempre. Los vectores aprobados de márgenes se conservan. Los vectores entre elementos añaden la excepción aprobada a la expectativa anterior para el CRLF interior. [Vectores de márgenes](../../development/v085-evidence-query-vectors/xml-document-whitespace.json) · [Vectores entre elementos](../../development/v085-evidence-query-vectors/xml-interelement-whitespace.json).

Usa el detector actual de fila completa como referencia antes de mostrar más
texto. Contrasta las vistas sin tratar, decodificada localmente y estructural
canónica. Escanea secuencias contiguas y separadas por espacios en orden de
origen y de clave canónica, incluidos nombres, atributos, comentarios y CDATA.
Atribuye tramos a los indicios de cada vista. Si normalizar (Unicode confuso,
base64 admitido y referencias XML numéricas o predefinidas) vincula un indicio
a varios tramos, neutraliza la unión en todos los valores implicados. Si un
token opaco codificado impide atribución más fina, neutraliza ese token.
Ante ambigüedad dentro de un valor que sí se pudo analizar, omite solo el valor
o los valores implicados, con diagnóstico, y conserva los campos hermanos
verificados independientemente. Revalida el texto saneado antes de envolverlo.
Si queda un indicio sin atribuir, bloquea esa presentación y emite cita y
diagnóstico. La excepción de fallo cerrado se revisa con el comportamiento
normal por tramo.

## Límites y pruebas de publicación

Techos propuestos por fila: 64 KiB de entrada, 32 KiB de inspección decodificada,
256 escalares, profundidad 16, 8 KiB por valor XML, 256 nodos XML, profundidad
16, 64 atributos por documento y 64 tokens codificados reconocidos. Máximo de
32 avisos y el presupuesto actual de salida por herramienta. Usa aritmética
comprobada y buffers acotados. No trunca un valor antes de inspeccionarlo para
luego presentar su prefijo como limpio. Si se alcanza un límite local, marca
el valor como no disponible con aviso. Si la estructura no se puede aislar,
aplica el resultado de fila no presentable. Devuelve un resultado explícito
al cancelar. Un fallo del guard no crea evidencia ni citas.

Ejecuta los 19 vectores de URL aprobados sin editar y compara los veredictos de
instrucciones. Por cada indicio antes bloqueado y ahora ocultado en parte,
comprueba que el resultado excluye el indicio y las representaciones
reversibles del tramo. Prueba falsos positivos, valores repartidos entre campos,
XML mal formado, atributos, comentarios, CDATA, codificación, entradas muy
largas y límites de expansión. Comprueba que cambiar un nombre de campo nunca
concede un tipo autenticado ni amplía permisos. Prueba TUI, CLI y adaptador de
modelo, citas y reproducción firmada, coste acotado y salida hacia un modelo
falso. Repite tres veces los controles privados y ejecuta el workflow de
publicación después de revisar los resultados.

[Vectores sintéticos](../../development/v085-evidence-query-vectors/vectors.json) · [Generador](../../development/v085-evidence-query-vectors/generate.py).
