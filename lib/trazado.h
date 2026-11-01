#ifndef TRAZADO_H
#define TRAZADO_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "breakpoints.h"

/* Pre: 'pid' es el identificador del hijo trazado y vivo de este proceso;
 *      'RUTA_OBJETIVO' existe y es ejecutable.
 * Post: habilita el trazado del proceso actual por su padre y reemplaza su
 *       ejecucion por el programa objetivo. No vuelve si exec funciona;
 *       devuelve EXIT_FAILURE si algo fallo. */
int rutina_hijo(void);

/* Pre: 'pid' es el identificador del hijo ya trazado y vivo.
 * Post: espera su arranque, instala los breakpoints de los desafios, los
 *       intercepta y resuelve uno por uno, y espera su finalizacion.
 *       Devuelve EXIT_SUCCESS si todo salio bien, o EXIT_FAILURE y deja el
 *       hijo liberado si algo fallo. */
int rutina_observador(pid_t pid);

#endif
