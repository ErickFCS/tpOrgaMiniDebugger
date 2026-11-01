#include "trazado.h"

#include <stdio.h>
#include <stdlib.h>
#include <sys/types.h>
#include <unistd.h>

static const char *MSG_ERROR_FORK = "error: fallo el fork del proceso hijo";

#define PID_HIJO      0
#define ERROR_SYSCALL (-1)

/* Pre: ninguna.
 * Post: crea un hijo que corre el programa objetivo y lo observa como
 *       trazador hasta su finalizacion. Devuelve EXIT_SUCCESS si el hijo
 *       resolvio todos los desafios, o EXIT_FAILURE si fallo el fork, el
 *       objetivo o la resolucion de un desafio. */
int main(void) {
  pid_t pid_hijo = fork();

  if (pid_hijo == ERROR_SYSCALL) {
    perror(MSG_ERROR_FORK);
    return EXIT_FAILURE;
  }

  if (pid_hijo == PID_HIJO) {
    return rutina_hijo();
  }

  return rutina_observador(pid_hijo);
}
