// Informe — Trabajo Práctico Integrador: trazador de la "Bomba" con ptrace.
// Compilar: typst compile informe.typ informe.pdf

#set page(paper: "a4", margin: 1in)
#set text(font: "New Computer Modern", size: 11pt, lang: "es")
#set par(justify: true, leading: 0.62em)
#set heading(numbering: "1.1")

#show heading.where(level: 1): it => {
  set text(size: 15pt, weight: "bold")
  v(0.8em)
  it
  v(0.4em)
}
#show heading.where(level: 2): it => {
  set text(size: 12pt, weight: "bold")
  v(0.5em)
  it
  v(0.2em)
}
#show heading.where(level: 3): it => {
  set text(size: 11pt, weight: "semibold")
  v(0.4em)
  it
  v(0.1em)
}

// ---------- Portada ----------
#align(center)[
  #v(1.5cm)
  #image("Imagenes/logo-fiuba.png", width: 11cm)
  #v(2.5cm)
  #text(size: 12pt)[Universidad de Buenos Aires\
  Facultad de Ingeniería\
  Organización del Computador (TB023)]
  #v(1.2cm)
  #text(size: 28pt, weight: "bold")[Trabajo Práctico Integrador]
  #v(0.8cm)
  #text(size: 15pt)[Trazador de la "Bomba" con `ptrace`\
  Ingeniería inversa en tiempo de ejecución e inyección de claves]
  #v(2.2cm)
  #text(size: 17pt, weight: "bold")[Erick Fernando Carvalho Sanchez]
  #v(0.2cm)
  #text(size: 12pt)[Padrón 115509]
  #v(1fr)
  #text(size: 12pt)[BUENOS AIRES 2026]
]

#pagebreak()

// ---------- Índice ----------
#outline(title: [Índice], depth: 2)
#pagebreak()

// ---------- 1. Introducción ----------
= Introducción

== Motivación

El presente trabajo práctico integra los contenidos de la materia Organización del Computador aplicándolos sobre un problema real de ingeniería inversa dinámica. A diferencia de los ejercicios clásicos de análisis estático, la "Bomba" planteada genera sus claves de manera aleatoria en cada ejecución, de modo que es imposible obtenerlas inspeccionando el binario. Esta particularidad obliga a intervenir el proceso *durante* su ejecución, observando el estado interno del programa en el instante preciso en que cada clave es evaluada.

Este escenario condensa varios de los conceptos centrales de la materia: la organización de la memoria de un proceso (segmentos de código, pila y registros), el modelo de ejecución de la arquitectura x86-64, las convenciones de llamada de la ABI System V, la representación de enteros y de punto flotante IEEE 754, y la interacción entre procesos a través de las facilidades que provee el sistema operativo.

== Objetivo

Desarrollar un programa en lenguaje C que ejecute el binario objetivo `Bomba` como proceso hijo, lo trace mediante la llamada al sistema `ptrace(2)` y, al alcanzar cada punto de verificación de las seis etapas del desafío, inyecte la clave correcta directamente en los registros o en la pila del proceso trazado, de forma que todas las comparaciones se satisfagan y la bomba quede desactivada.

== Alcance

El alcance del trabajo comprende:

- El análisis del binario objetivo para identificar los puntos de intercepción y los registros involucrados en cada etapa.
- La implementación de un trazador en C estándar (C99) sobre GNU/Linux que intercepte y resuelva las seis etapas.
- La compilación del binario, sin dependencias externas más allá de la biblioteca estándar de C y la API de procesos de GNU/Linux.

Quedan fuera del alcance la modificación del binario objetivo, la resolución estática de las claves y cualquier mecanismo de inyección que no sea a través de `ptrace`.

== Herramientas utilizadas

- *GDB y objdump*: análisis estático preliminar del binario y verificación del desensamblado.
- *Ghidra*: descompilación del binario y localización de las comparaciones de cada etapa.
- *GCC 15*: compilación del trazador con `-Wall -Wextra -std=c99`.
- *GNU Make*: automatización del build.
- *clangd y clang-format*: asistencia de edición y formateo del código fuente.
- *GNU/Linux (Fedora)*: plataforma de desarrollo y ejecución.

// ---------- 2. Interpretación de la consigna ----------
= Interpretación de la consigna

== Restricciones

Del enunciado se extraen las siguientes restricciones operativas:

- Las claves no están precodificadas: se generan aleatoriamente en cada ejecución, por lo que el análisis debe ser necesariamente dinámico.
- Las claves deben inyectarse "en los registros apropiados en el momento correspondiente", es decir, la intervención debe ocurrir entre la generación de la clave y la comparación que la valida.
- La entrega incluye el código fuente, las instrucciones de compilación y ejecución, y el ejecutable.
- La resolución exitosa de las seis etapas junto con este informe conforman la aprobación.

== Expectativas

Se espera que el programa trazador:

1. Ejecute la bomba como proceso hijo bajo control de `ptrace`.
2. Detenga al hijo exactamente en la instrucción de comparación de cada etapa.
3. Obtenga del estado del proceso (registros de propósito general, registros de punto flotante y pila) la clave generada aleatoriamente.
4. Coloque la clave en el lugar donde la comparación espera encontrarla.
5. Reanude la ejecución y repita el procedimiento hasta la sexta etapa.
6. Espere la finalización del hijo y reporte el éxito o el fallo con su código de salida.

== Solución propuesta

La solución adoptada consiste en un trazador que instala un *breakpoint* de software (opcode `INT3`, `0xCC`) sobre la instrucción de comparación de cada etapa. Cuando el hijo alcanza un breakpoint, el kernel lo detiene y notifica al trazador con `SIGTRAP`; en ese instante el trazador lee los registros y la pila del hijo, calcula la clave esperada a partir de ellos, la escribe en la posición que la comparación inspecciona, restaura la instrucción original, rebobina el contador de programa (`RIP`) para que la comparación se ejecute con el valor inyectado y reanuda al hijo. El ciclo se repite seis veces, una por etapa.

// ---------- 3. Principio técnico base ----------
= Principio técnico base

== ptrace

`ptrace(2)` es la llamada al sistema que permite a un proceso (el *trazador*) observar y controlar a otro (el *trazado*), manipular su memoria y sus registros, y recibir una notificación por cada cambio de estado relevante. El flujo general utilizado es:

+ El hijo ejecuta `PTRACE_TRACEME`, declarando que su padre será su trazador, y luego `execl` sobre el binario objetivo. El propio `exec` detiene al hijo con `SIGTRAP`, lo que constituye el primer punto de sincronización.
+ El trazador localiza la dirección base donde el kernel cargó el binario, leyendo `/proc/<pid>/maps`. Dado que el binario es un PIE (ejecutable independiente de la posición), todas las direcciones de las instrucciones son relativas a esa base.
+ Para cada etapa, el trazador guarda la palabra de memoria original en el punto de intercepción y escribe en su primer byte el opcode `INT3`.
+ El ciclo de intercepción: `waitpid` bloquea al trazador hasta que el hijo cambia de estado; un `SIGTRAP` indica un breakpoint alcanzado. El trazador identifica el breakpoint por la dirección (`RIP - 1`, porque la trampa avanza una instrucción), ejecuta la operación de resolución de esa etapa, restaura la palabra original, rebobina `RIP` y reanuda con `PTRACE_CONT`.
+ Al agotarse las etapas, el trazador espera la finalización natural del hijo.

== Inyección de claves: alternativas consideradas

- *Modificar los registros que contienen la clave*: inviable en general, porque en varias etapas la clave generada se compara contra una posición de la pila y no contra un registro; reescribir el registro no altera la pila.
- *Reescribir el código de comparación* para que siempre compare igual: equivale a parchear el binario, contradice el espíritu de la consigna de "leer las claves" e inyectarlas.
- *Desviar la ejecución a un gadget propio*: requiere mapear memoria ejecutable en el proceso trazado, complejidad innecesaria para el objetivo.
- *Inyectar el valor esperado en la posición que la comparación lee*: se apoya en la semántica exacta de cada comparación observada en el desensamblado y usa la misma primitiva de escritura de memoria para todas las etapas.

== Justificación de la elección

Se eligió *inyectar la clave en la posición que la comparación lee* (pila o registro, según la etapa) por tres razones. Primero, es la opción que respeta literalmente la consigna: las claves se leen del estado del proceso y se escriben de vuelta en él, sin alterar el flujo de control. Segundo, unifica el mecanismo: las seis etapas se resuelven con la misma primitiva (`leer` estado, `escribir` clave en la posición correspondiente), variando únicamente de dónde se extrae el valor y dónde se deposita. Tercero, es robusta ante la variabilidad de la clave: como el valor inyectado se calcula a partir de los registros en el momento de la trampa, funciona para cualquier clave que la bomba genere en esa ejecución.

// ---------- 4. Prerrequisitos ----------
= Prerrequisitos de compilación y ejecución

== Requisitos

- GNU/Linux en arquitectura x86-64. El uso de `ptrace`, `/proc/<pid>/maps` y los registros descritos es específico de esta plataforma.
- `gcc` (o cualquier compilador C99) y `make`.
- El binario objetivo `Bomba` ubicado en el directorio raíz del proyecto (la ruta está fijada en `lib/trazado.c` como `./Bomba`).

== Compilación

Desde la raíz del proyecto:
```
$ make 
```
El `Makefile` compila cada módulo de `lib/` y `src/main.c` a objetos dentro de `build/`, y enlaza el ejecutable `tracer` en la raíz. Las banderas usadas son `-Wall -Wextra -std=c99 -Ilib`.

== Ejecución

```
$ ./tracer
```

El programa no recibe argumentos: al iniciarse crea el proceso hijo, traza la bomba y la desactiva íntegramente, imprimiendo por pantalla la salida habitual de la bomba (las seis etapas se resuelven sin interacción del usuario). El código de salida `0` indica el éxito.

== Recomendaciones y alternativas

- Si el entorno impone restricciones sobre `ptrace` (por ejemplo, `kernel.yama.ptrace_scope` en modo estricto), ejecutar con `CAP_SYS_PTRACE` o ajustar el alcance del mecanismo; en una instalación estándar de escritorio no es necesario.
- Como alternativa de compilación sin `make`, basta `gcc -o tracer src/main.c lib/memoria.c lib/breakpoints.c lib/trazado.c -Ilib -std=c99`.
- Para depurar el trazador resulta útil `strace -f` sobre el propio tracer y `gdb attach` al hijo en los puntos de parada.

// ---------- 5. Estructura del proyecto ----------
= Estructura del proyecto

#figure(
  table(
    columns: (auto, auto),
    align: (left, left),
    stroke: 0.5pt,
    [*Ruta*], [*Responsabilidad*],
    [`src/main.c`], [Punto de entrada: crea el pipe de entrada, el proceso hijo, y bifurca entre la rutina del hijo y la del observador.],
    [`lib/trazado.c/.h`], [Lógica del trazador: registros, base del binario, instalación/remoción de breakpoints, bucle de intercepción y operaciones de cada etapa.],
    [`lib/breakpoints.c/.h`], [Primitivas de breakpoint: guardar la palabra original e insertar el `INT3`, y restaurarla.],
    [`lib/memoria.c/.h`], [Acceso a memoria del trazado de longitud arbitraria, alineando por palabras de 8 bytes.],
    [`Makefile`], [Automatización de la compilación y el enlace.],
  ),
  caption: [Estructura del proyecto],
)

== Motivación y alternativas

La primera versión del trazador era un único archivo `main.c`. A medida que creció la variedad de operaciones (leer/escribir memoria alineada, instalar breakpoints, resolver cada etapa), se adoptó una estructura modular por responsabilidades. Las alternativas evaluadas fueron:

- *Archivo único*: simple para un prototipo, pero con más de 700 líneas mezclando cinco responsabilidades distintas y duplicación de lógica de escritura alineada. Dificultaba el desarrollo.
- *Un módulo por etapa del desafío*: generaría seis archivos casi idénticos, con el consiguiente costo de mantenimiento; las etapas comparten mecanismo y solo varían en el origen y destino de la clave.
- *Módulos por capacidad técnica* (elección adoptada): `memoria` para el acceso a memoria del trazado, `breakpoints` para la trampa de software y `trazado` para la orquestación. Cada módulo tiene una única responsabilidad, una interfaz mínima declarada en su cabecera y puede razonarse y probarse en forma independiente.

La estructura elegida mantiene cada archivo por debajo de unas 600 líneas, evita duplicación (por ejemplo, la escritura alineada por palabras se implementa una sola vez en `memoria.c` y la usan tanto la instalación de breakpoints como las inyecciones de claves) y hace explícita la separación entre "cómo tocar la memoria del proceso" y "qué hacer en cada etapa".

// ---------- 6. Descripción de cada módulo ----------
= Descripción de cada módulo

== memoria

El módulo `memoria` resuelve el problema central de que `ptrace` solo permite leer y escribir *palabras completas* de 8 bytes, mientras que las claves ocupan 4 bytes y pueden no estar alineadas.

*`leer_memoria(pid, direccion, buffer, tamano)`*: recorre el rango pedido leyendo fragmentos. Para cada fragmento calcula la dirección de la palabra alineada que lo contiene (`direccion & ~7`), el desplazamiento dentro de la palabra, lee la palabra completa con `PTRACE_PEEKTEXT` (reintentando ante `EINTR` y distinguiendo el error real del valor legítimo `-1`, para lo cual resetea `errno` antes de la llamada) y copia la porción pedida al buffer.

*`escribir_memoria(pid, direccion, datos, tamano)`*: escribe sin destruir el resto de cada palabra. El procedimiento:

+ Calcula cuántas palabras abarca la escritura: `(desplazamiento_inicial + tamano + 7) / 8`.
+ Construye un arreglo de descriptores de palabra, cada uno con su dirección, el desplazamiento del primer byte a modificar dentro de la palabra, cuántos bytes se modifican y el offset de esos bytes dentro de los datos originales.
+ Lee el contenido original de cada palabra (necesario para preservarlo).
+ Aplica la escritura: para cada palabra copia el original, superpone los bytes nuevos y escribe el resultado con `PTRACE_POKETEXT`. Si una escritura falla, restaura en orden inverso las palabras ya escritas (rollback).

Este módulo es la base sobre la que se apoyan tanto la inyección de claves como la instalación de breakpoints.

== breakpoints

Representa la trampa de software como una estructura con la dirección de la instrucción, la palabra original y la operación que resuelve la etapa asociada.

*`poner_breakpoint`*: lee la palabra original con `leer_memoria`, reemplaza su byte menos significativo por el opcode `INT3` (`0xCC`) y escribe la palabra modificada. El reemplazo del byte menos significativo es correcto porque x86 es *little-endian*: el byte de menor peso de la palabra es el que ocupa la dirección más baja, exactamente donde comienza la instrucción a interceptar.

*`sacar_breakpoint`*: restaura la palabra original con `PTRACE_POKETEXT`, dejando la instrucción intacta para su ejecución.

== trazado

Concentra la orquestación:

*`rutina_hijo`*: ejecuta `PTRACE_TRACEME` y reemplaza la imagen del proceso por la bomba con `execl`. El `exec` detiene al hijo, sincronizando ambas rutinas.

*`direccion_base`*: construye la ruta `/proc/<pid>/maps`, la recorre línea por línea buscando el primer mapeo que mencione al binario objetivo y extrae la dirección de inicio con `sscanf` sobre el formato `%lx-%lx %7s`.

*`poner_breakpoints` / `sacar_breakpoints`*: cargan el vector global de breakpoints sumando a la base el offset de cada etapa (obtenidos del análisis estático) y removidos al finalizar o ante un fallo.

*`esperar_pausa`*: encapsula `waitpid` con reintento ante `EINTR`.

*`esperar_breakpoint`*: espera un `SIGTRAP`; si el hijo se detiene por otra señal la reenvía con `PTRACE_CONT` y sigue esperando; si el hijo termina de forma inesperada lo reporta.

*`manejar_breakpoint`*: núcleo del mecanismo. Ejecuta la operación de la etapa, saca el breakpoint (restaura la instrucción) y rebobina `RIP` a la dirección de la trampa para que la instrucción original se ejecute. Sin el rebobinado, el hijo reanudaría después de la comparación sin haberla evaluado.

*`procesar_trampa`*: identifica el breakpoint a partir de `RIP - 1` (la señal llega *después* de ejecutar el `INT3`, por lo que `RIP` ya avanzó), incrementa el contador de etapas resueltas y reanuda sin señal.

*Operaciones de etapa*: cada etapa extrae la clave de su fuente y la escribe en su destino:

- *Etapa 1 (entero)*: lee `r15` y escribe el valor como `int` en `rsp + 0x44`.
- *Etapa 2 (flotante)*: lee el registro `xmm3` (a través de `PTRACE_GETFPREGS`, campo `xmm_space`) y escribe el `float` en `rsp + 0x48`.
- *Etapa 3 (entero)*: lee `rbx` y escribe en `rsp + 0x44`.
- *Etapa 4 (texto)*: copia el puntero al string esperado de `rsi` a `rdi` (los dos primeros argumentos de `strcmp` según la ABI System V).
- *Etapa 5 (entero)*: lee `rbx` y escribe en `rsp + 0x44`.
- *Etapa 6 (flotante)*: lee `xmm4` y escribe en `rsp + 0x4c`.

== main

Punto de entrada mínimo: crea un pipe y duplica su extremo de lectura sobre el stdin del proceso (que el hijo hereda tras el `fork`), de modo que la bomba lea su entrada del pipe en lugar del teclado. Realiza el `fork` y distribuye los roles: en el hijo llama a `rutina_hijo`; en el padre escribe en el pipe una línea parseable por etapa, cierra el extremo de escritura y llama a `rutina_observador`, que secuencialmente espera el arranque, localiza la base, instala los breakpoints, reanuda al hijo, resuelve las seis etapas y espera su finalización. Si algún paso falla, remueve los breakpoints instalados y libera al hijo.

// ---------- 7. Análisis estático con Ghidra ----------
= Análisis estático con Ghidra

== Razones de la elección y alternativas

Se eligió Ghidra por ser una herramienta libre, multiplataforma y con un descompilador de alta calidad que presenta el equivalente en C del binario, acelerando la identificación de estructuras de control y comparaciones. Las alternativas consideradas fueron IDA Pro (propietaria, con versión gratuita limitada), Binary Ninja (propietaria) y el análisis manual con `objdump` y GDB (viable, pero notablemente más lento para reconstruir la lógica de alto nivel). Para verificaciones puntuales del desensamblado se usó `objdump -d`, cuyas direcciones coinciden con las de Ghidra al tratarse del mismo formato ELF.

== Creación del proyecto y análisis del binario

El flujo seguido fue: importar `Bomba` como archivo nuevo (proyecto no compartido), aceptar el análisis automático con las opciones por defecto (que incluyen la detección de funciones, el desensamblado y el análisis de referencias), y esperar la finalización del análisis. El binario es un ELF x86-64 tipo PIE, sin símbolos de depuración; las funciones se identifican por las referencias de llamada.

== Búsqueda de la sección .text y código descompilado

En el *Listing* se localizó la sección `.text` y se inspeccionó la función principal descompilada, que concentra las seis etapas como una secuencia de bloques lineales: cada etapa imprime su prompt, lee la entrada del usuario con `fgets`, convierte con `sscanf` y compara. El patrón `cmp $0x1,%eax` tras cada `sscanf` valida la cantidad de conversiones, y la comparación de la clave sigue inmediatamente después.

== Identificación de instrucciones de comparación y registros clave

Las comparaciones identificadas en el desensamblado fueron:

#figure(
  table(
    columns: (auto, auto, auto, auto),
    align: (center, left, left, left),
    stroke: 0.5pt,
    [*Etapa*], [*Instrucción*], [*Fuente de la clave*], [*Destino de la inyección*],
    [1], [`cmp %r15d,0x44(%rsp)`], [`r15`], [`rsp + 0x44`],
    [2], [`ucomiss 0x48(%rsp),%xmm3`], [`xmm3`], [`rsp + 0x48`],
    [3], [`cmp %ebx,0x44(%rsp)`], [`rbx`], [`rsp + 0x44`],
    [4], [`call strcmp@plt`], [`rsi` (2do arg.)], [`rdi` (1er arg.)],
    [5], [`cmp %ebx,0x44(%rsp)`], [`rbx`], [`rsp + 0x44`],
    [6], [`ucomiss 0x4c(%rsp),%xmm4`], [`xmm4`], [`rsp + 0x4c`],
  ),
  caption: [Comparaciones identificadas por etapa],
)

La lectura del código descompilado permite deducir la semántica de cada comparación: en las etapas de enteros, la clave generada reside en un registro (`r15` o `rbx`) y se compara contra una posición de la pila, por lo que inyectar el valor del registro en esa posición de la pila satisface la igualdad. En las de punto flotante ocurre lo mismo con el registro `xmm` correspondiente (xmm3 y xmm4 se leen del campo xmm_space de user_fpregs_struct, donde cada registro xmmN ocupa 16 bytes). En la etapa de texto, la bomba llama a `strcmp` con el string esperado como segundo argumento (`rsi`) y la entrada del usuario como primero (`rdi`); invertir el puntero de `rsi` a `rdi` hace que se compare el string esperado consigo mismo.

== Obtención de los offsets de instrucción

Como el binario es PIE, Ghidra muestra las direcciones de imagen (image base 0). Los offsets de las instrucciones de comparación respecto de la base de carga se tomaron directamente del *Listing*: `0x176e`, `0x17c8`, `0x182f`, `0x18ae`, `0x1911` y `0x195f` para las etapas 1 a 6 respectivamente. Estos valores se verificaron con `objdump -d` y se fijaron como constantes simbólicas en `lib/trazado.c` (`OFFSET_FASE_1` a `OFFSET_FASE_6`).

// ---------- 8. Implementación ----------
= Implementación en el código con los resultados obtenidos

Los resultados del análisis se materializaron en el código de la siguiente manera:

- Los offsets de las comparaciones se declaran como constantes `OFFSET_FASE_1..6` y se combinan con la base obtenida de `/proc/<pid>/maps` para calcular la dirección absoluta de cada breakpoint.
- La tabla `DESAFIOS` asocia cada offset con la operación que resuelve su etapa, de modo que el bucle de intercepción es genérico: no conoce las etapas, solo recorre la tabla.
- Cada operación implementa la semántica deducida en el análisis: las de enteros leen el registro fuente con `PTRACE_GETREGS` y escriben el valor en la posición de la pila indicada mediante `escribir_memoria`; las de punto flotante leen los registros FPU con `PTRACE_GETFPREGS` y extraen el `float` del campo `xmm_space`; la de texto copia 4 bytes de `rsi` a `rdi` y persiste los registros con `PTRACE_SETREGS`.
- La máquina de estados del trazador (esperar trampa, procesar, reanudar) es la descrita en la sección del módulo `trazado`, y la inyección de claves reutiliza `escribir_memoria`, garantizando que las escrituras de 4 bytes no destruyan el resto de la palabra de pila.

// ---------- 9. Pruebas y problemas ----------
= Pruebas y problemas durante la implementación

== Metodología de prueba

Las pruebas consistieron en ejecuciones completas del trazador verificando la salida de la bomba, el código de retorno y la ausencia de mensajes de error. Se ejecutaron decenas de corridas para cubrir la variabilidad de las claves aleatorias, además de casos de error (binario ausente, entrada nula) para validar el manejo de fallos.

== Resultados

En todas las ejecuciones las seis etapas se resolvieron y la bomba reportó su desactivación con código de salida 0. Las comparaciones de enteros (etapas 1, 3 y 5), las de punto flotante (2 y 6) y la de texto (4) se satisfacen de forma consistente para cualquier clave generada.

== Problemas encontrados y su resolución

*Detención por señal tras el breakpoint.* El primer intento reanudaba al hijo con `PTRACE_CONT` sin restaurar la instrucción: el `INT3` volvía a disparar la trampa en un bucle. La solución fue el protocolo completo: restaurar la palabra original, rebobinar `RIP` y reanudar; el breakpoint se reinstala solo si fuera necesario (en este diseño, cada breakpoint se alcanza una única vez).

*Escrituras no alineadas de 4 bytes.* Inyectar un `int` en `rsp + 0x44` con una escritura de palabra completa corrompía los 4 bytes adyacentes. Se resolvió implementando `escribir_memoria` con el esquema de descriptores de palabra descrito en la sección del módulo `memoria`, que preserva los bytes fuera del rango solicitado.

*Lectura de la clave de punto flotante.* El registro `xmm0` no es accesible con `PTRACE_GETREGS`; se requirió `PTRACE_GETFPREGS` y localizar el valor dentro del campo `xmm_space` de `user_fpregs_struct`, cuyo layout sigue el orden de los registros `xmm0` a `xmm15` en bloques de 16 bytes.

*Etapa de texto.* La comparación usa `strcmp`, que no trabaja sobre registros de datos sino sobre los punteros pasados como argumentos. Para cumplir la consigna de inyectar en "los registros apropiados", se modificó el registro clave que representa el segundo argumento: se copió el puntero de `rsi` (string esperado) a `rdi`, de modo que `strcmp` compara el string esperado consigo mismo y devuelve 0.

*Entrada del usuario requerida.* El trazador corrige la comparación de la clave, no el parseo de la entrada: en cada etapa la bomba valida con `cmp $0x1,%eax` que `sscanf` haya convertido la entrada del usuario, y esa validación ocurre *antes* del punto de intercepción. Si la entrada es vacía o de un tipo incorrecto, el salto condicional desvía la ejecución a la ruta de estallido y el breakpoint nunca se alcanza. Por eso la entrada debe existir y ser parseable (un entero en las etapas 1, 3 y 5, un flotante en 2 y 6, un string no vacío en 4), aunque su *valor* es irrelevante: el trazador lo sobrescribe en la pila antes de la comparación. La solución adoptada fue desacoplar al usuario por completo: `main` crea un pipe antes del `fork` y duplica su extremo de lectura sobre el stdin del hijo, y el padre escribe en el pipe una línea parseable (`1`) por cada etapa. El resultado es una ejecución desatendida: `./tracer` corre sin interacción y funciona incluso con stdin cerrado.

*Finalización con error del hijo.* Cuando la bomba estalla, termina con un código de salida distinto de 0 y el trazador aún tenía breakpoints instalados; el intento de restaurarlos generaba el error `No such process` (`ESRCH`), porque el proceso ya no existe tras ser recolectado por `waitpid`. Se corrigió en dos niveles: `escribir_palabra` (la primitiva de escritura de `memoria.c`) tolera `ESRCH` y lo trata como éxito, dado que no hay nada que restaurar sobre un proceso inexistente; y la limpieza de `rutina_observador` actúa solo sobre los breakpoints efectivamente instalados. Con esto el fallo se reporta una única vez y sin ruido.

// ---------- 10. Conclusión ----------
= Conclusión

El trabajo permitió consolidar, sobre un problema concreto y verificable, los conceptos de organización del computador abordados en la materia: el modelo de memoria de un proceso en GNU/Linux, la convención de llamada x86-64, la representación de enteros y de punto flotante, y la interacción entre procesos mediante las facilidades del kernel. La implementación final resuelve las seis etapas de la bomba de forma determinista para cualquier clave aleatoria generada, con un código modular en C99 que compila sin advertencias.

== Pensamientos finales

La parte más formativa fue el análisis estático con Ghidra: traducir el desensamblado a una semántica de "dónde está la clave y qué compara la instrucción" es exactamente el tipo de razonamiento sobre la máquina que la materia propone. El segundo aprendizaje relevante fue el protocolo de intercepción de breakpoints (guardar, restaurar, rebobinar, reanudar), donde cada paso fuera de orden produce comportamientos difícilmente depurables.

== Mejoras posibles

- *Tabla de configuración externa*: mover los offsets y la ruta del binario a un archivo de configuración para no recompilar ante cambios del objetivo.
- *Instalación y remoción única de breakpoints*: reutilizar cada breakpoint en lugar de removerlo tras la primera trampa, relevante si el objetivo pasara varias veces por el mismo punto.

== Alternativas

Una implementación basada en `process_vm_readv`/`process_vm_writev` con señales `SIGSTOP` manuales podría evitar `ptrace`, pero perdería la notificación síncrona por instrucción que ofrecen los breakpoints de software. Un enfoque de depuración con GDB scriptado habría resuelto el problema sin escribir C, pero la consigna exige el programa en C y el control fino que `ptrace` ofrece resultó la herramienta natural para ello.
