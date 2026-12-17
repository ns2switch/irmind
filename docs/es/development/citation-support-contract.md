# Comprobación local del respaldo de las citas

[English](../../development/citation-support-contract.md)

Propuesta para v0.8.4. La comprobación ocurre en local, con filas
autenticadas del caso, después del filtro de la respuesta y antes de
presentar una afirmación como hecho.

## Afirmaciones y campos verificados

Reconoce un conjunto acotado de afirmaciones explícitas. Procesa una frase
o afirmación estructurada a la vez, con sus propias citas. Admite RFC 3339 y
formatos explícitos de fecha UTC, IP textuales canónicas, hashes completos,
IDs de evento explícitos y nombres acotados de cuentas, hosts, ficheros y
procesos. Normaliza a UTC con la precisión de la afirmación. Los nombres de
Windows se pueden comparar sin distinguir mayúsculas dentro del mismo
campo tipado. Conserva la distinción para sistemas en los que importa.
No deduzcas la zona horaria, partes de la fecha o un hash abreviado.

Conserva el rol de cada valor. La hora de un inicio de sesión correcto no
respalda la hora de creación de cuenta. Para marcar una afirmación como
respaldada, exige una relación de eventos y campos registrada. Una creación
de cuenta de Windows requiere, por ejemplo, que la misma fila citada lleve
el proveedor Security autenticado, ID 4720, la cuenta objetivo y la hora
del evento de creación. Que el valor aparezca en un comentario o mensaje
del controlador no demuestra esa relación. Separa las afirmaciones
compuestas. Comparaciones, causalidad, motivos, roles ambiguos y cruces
entre filas sin regla quedan como no comprobables.

En un caso exclusivamente local, una afirmación de creación de cuenta en
Linux también puede usar una fila con vínculos firmados de `parser-linux` y
`mapping-linux-auth-extraction`, `syslog.appname=useradd` y un mensaje que empieza por
`new user: name=<cuenta>, UID=<decimal>` y la marca de tiempo explícita de
esa misma fila. La marca original debe coincidir con la hora indexada.
La comparación de cuentas Linux distingue mayúsculas y minúsculas. Un
mensaje parecido de otro programa, una hora inferida o una fila de un
decodificador ajeno a la regla no respaldan esta relación.

Resuelve cada cita por SHA-256 de la fuente e índice exacto. Comprueba el
alcance del caso, la procedencia y la fila con el circuito de custodia
vigente. Acota el primer perfil a 32 afirmaciones comprobables, ocho
citas por afirmación y los límites actuales de tiempo y memoria. Si la
resolución o extracción se agota, indica que no se pudo comprobar.
Aplica a la evidencia original los controles actuales de ContentGuard.

## Resultado para el analista y persistencia

- Respaldada. Las filas autenticadas contienen todos los valores relevantes
  y la relación registrada. Se muestran las coordenadas exactas.
- No respaldada. Las filas se resuelven y carecen de los valores o de la
  relación, o los contradicen.
- No comprobable. Falta una fila, la afirmación queda fuera de la gramática
  admitida o el resultado es ambiguo o incompleto.

Muestra el resultado junto a la afirmación. Las afirmaciones sin respaldo
se muestran como texto no verificado del modelo en la revisión local.
El informe solo presenta como hechos afirmaciones respaldadas que cumplen
las reglas vigentes de confirmación. Guarda la comprobación con la respuesta
en su campo de texto firmado, mediante una sección fija generada por IRMind.
Escapa la respuesta del modelo para que no suplante esa sección. Se usan
el formato de caso y el esquema de exportación vigentes. Un objeto firmado
estructurado posterior requiere su propia propuesta.

Opcionalmente, pide al modelo en el mismo turno que corrija o retire las
afirmaciones enumeradas, una sola vez. Admite la petición bajo el presupuesto
preventivo, usa solo el contexto ya permitido, desactiva herramientas en la
corrección y repite la comprobación local. Conserva el aviso cuando el
presupuesto, el alcance o la verificación impidan corregir.

[Ejemplos sintéticos reproducibles](../../development/citation-support-vectors.json)
