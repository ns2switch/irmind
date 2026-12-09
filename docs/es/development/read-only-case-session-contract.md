# Sesiones de solo lectura durante una sesión de firma

Estado **propuesto para v0.9**. Las primeras operaciones son búsqueda indexada
local, cronología y lectura de un registro. La sesión de firma conserva las
operaciones que emiten una entrada firmada, ejecutan una herramienta del modelo,
abren un original sin copia o recuperan datos. Se mantienen los contratos
vigentes de codificación del caso y de la exportación.

## Confianza y acceso

Un lector independiente abre el almacén del caso en modo de solo lectura. El
lector carece de acceso al keystore cifrado, a las claves de firma y a las
credenciales del proveedor. Tampoco crea un keystore, repara el almacenamiento
ni reanuda un borrado. La autorización de lectura proviene del mismo acceso
local del operador que emplean los comandos actuales. La verificación usa una
huella de clave pública de Analyst aportada o confirmada previamente por el
operador y las claves de Agent vinculadas al historial autenticado del caso
bajo esa raíz de confianza. Una clave en la misma base de datos sin autenticar
es insuficiente para establecer confianza. Una raíz ausente o ambigua, una
marca de borrado o un borrado en curso impiden la consulta.

El lector queda vinculado al UUID del caso, a las cabezas verificadas de
auditoría y de operaciones y al inventario autenticado de artefactos. Las
lecturas proceden de una sola instantánea de la base de datos. El lector
retiene la instantánea y los descriptores ya verificados durante la consulta.
Comprueba los bytes de los artefactos que usa contra ese inventario. Un
descriptor abierto por sí solo no autentica una modificación posterior. Si
cambia el conjunto de artefactos necesario, el lector usa la
instantánea exacta si todavía puede verificarla, o devuelve un diagnóstico fijo
para reintentar. Se aplican el alcance del caso y ContentGuard como hasta ahora.
Cada resultado indica la cabeza de su instantánea. Los errores y la presentación
omiten las rutas privadas de almacenamiento. Leer no genera un recibo de custodia.

## Coordinación con la sesión de firma

El bloqueo exclusivo existente sigue siendo obligatorio para desbloquear el
keystore de firma y para toda escritura firmada. El lector usa una concesión
de lectura compatible con las escrituras normales del caso. Esta impide borrar
el caso o retirar físicamente la generación de artefactos retenida. Para
adquirir y liberar la concesión se reutilizan, cuando es posible, los bloqueos
del ciclo de vida del caso. El lector no puede recuperar secretos almacenados
ni en caché. Las lecturas habituales de la TUI pueden usar la sesión que ya
tiene abierto el keystore. El contrato se limita a procesos locales sin IPC.

## Aceptación

Prueba dos procesos independientes sobre un caso sintético mientras la sesión
de firma ingiere, añade registros, compacta y sella. Comprueba que el resultado
del lector es coherente y que cada fila mostrada se autentica contra las cabezas
declaradas. Comprueba que el borrado bloqueado por la concesión puede proceder
según las reglas vigentes cuando se libera. Sustituye por separado la raíz de
confianza, el UUID del caso y un artefacto indexado. Cada prueba debe fallar de
forma cerrada. Prueba intentos concurrentes de firma, la caída del escritor,
la conservación de los bytes del keystore y de la cadena firmada, y diagnósticos
estables en Linux, macOS y Windows. Una vez cualificada la implementación,
documenta en las dos lenguas la huella pública que debe aportar el operador y
los comandos de solo lectura.
