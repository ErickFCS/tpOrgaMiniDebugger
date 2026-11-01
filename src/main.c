#include "trazado.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

static const char *MSG_ERROR_FORK = "error: fallo el fork del proceso hijo";
static const char *MSG_ERROR_PIPE = "error: fallo al crear el pipe de entrada";
static const char *MSG_ERROR_DUP2 = "error: fallo al redirigir la entrada del hijo";
static const char *MSG_ERROR_ESCRITURA_PIPE = "error: fallo al escribir la entrada del hijo";

#define PID_HIJO      0
#define ERROR_SYSCALL (-1)
/* Extremo de escritura del pipe. */
#define EXTREMO_ESCRITURA 1
/* fd no abierto. */
#define FD_CERRADO (-1)
/* Cantidad de lineas de entrada que consume la bomba, una por etapa. */
#define CANTIDAD_ENTRADAS 6

/* Pre: 'fd_hijo' es un descriptor de archivo valido y abierto.
 * Post: escribe en 'fd_hijo' una linea de entrada parseable por cada etapa de
 *       la bomba y cierra el descriptor. El contenido es irrelevante para el
 *       trazador, solo debe poder parsearse. */
static void alimentar_entrada(int fd_hijo) {
  const char *linea = "1\n";

  for (int i = 0; i < CANTIDAD_ENTRADAS; i++) {
    if (write(fd_hijo, linea, strlen(linea)) == ERROR_SYSCALL) {
      perror(MSG_ERROR_ESCRITURA_PIPE);
      break;
    }
  }
  close(fd_hijo);
}

/* Pre: ninguna.
 * Post: crea un pipe y duplica su extremo de lectura sobre stdin del proceso
 *       actual. Devuelve el extremo de escritura, o FD_CERRADO si fallo. */
static int redirigir_entrada(void) {
  int pipefd[2];

  if (pipe(pipefd) == ERROR_SYSCALL) {
    perror(MSG_ERROR_PIPE);
    return FD_CERRADO;
  }
  if (dup2(pipefd[0], STDIN_FILENO) == ERROR_SYSCALL) {
    perror(MSG_ERROR_DUP2);
    close(pipefd[0]);
    close(pipefd[1]);
    return FD_CERRADO;
  }

  close(pipefd[0]);
  return pipefd[EXTREMO_ESCRITURA];
}

/* Pre: ninguna.
 * Post: crea un hijo que corre el programa objetivo con su entrada ya
 *       alimentada, y lo observa como trazador hasta su finalizacion.
 *       Devuelve EXIT_SUCCESS si el hijo resolvio todos los desafios, o
 *       EXIT_FAILURE si fallo el fork, el pipe, el objetivo o la resolucion
 *       de un desafio. */
int main(void) {
  int fd_entrada = redirigir_entrada();

  if (fd_entrada == FD_CERRADO) {
    return EXIT_FAILURE;
  }

  pid_t pid_hijo = fork();

  if (pid_hijo == ERROR_SYSCALL) {
    perror(MSG_ERROR_FORK);
    close(fd_entrada);
    return EXIT_FAILURE;
  }

  if (pid_hijo == PID_HIJO) {
    return rutina_hijo();
  }

  alimentar_entrada(fd_entrada);
  return rutina_observador(pid_hijo);
}
