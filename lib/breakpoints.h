#ifndef BREAKPOINTS_H
#define BREAKPOINTS_H

#include <stdint.h>
#include <sys/types.h>

typedef struct breakpoint breakpoint_t;

/* Un breakpoint instalado en el proceso trazado: 'direccion' es la direccion
 * de la instruccion reemplazada por el INT3, 'palabra_original' es el
 * contenido de esa palabra de memoria antes de instalarlo y 'operacion' es la
 * funcion que resuelve el desafio asociado al alcanzarse el breakpoint. */
struct breakpoint {
  uint64_t direccion;
  long palabra_original;
  int (*operacion)(pid_t pid, const breakpoint_t *breakpoint);
};

/* Pre: 'pid' es un proceso trazado detenido; 'direccion' es la direccion de
 *      una instruccion valida de su memoria; 'breakpoint' no esta cargado.
 * Post: carga en 'breakpoint' la palabra original y su direccion, e inserta
 *       un INT3 en el primer byte de esa direccion. Devuelve EXIT_SUCCESS o
 *       EXIT_FAILURE si ptrace falla. */
int poner_breakpoint(pid_t pid, uint64_t direccion, breakpoint_t *breakpoint);

/* Pre: 'pid' es un proceso trazado detenido; 'breakpoint' fue instalado en
 *      'pid' con poner_breakpoint y aun no fue sacado.
 * Post: restaura la instruccion original del breakpoint en la memoria de
 *       'pid'. Devuelve EXIT_SUCCESS o EXIT_FAILURE si ptrace falla. */
int sacar_breakpoint(pid_t pid, const breakpoint_t *breakpoint);

#endif
