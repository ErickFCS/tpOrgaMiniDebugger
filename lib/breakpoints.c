#include "breakpoints.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ptrace.h>
#include <sys/types.h>

#include "memoria.h"

#define TAMANO_PALABRA  sizeof(long)
#define MASCARA_UN_BYTE 0xffL
#define CODIGO_INT3     0xccL
#define ERROR_SYSCALL   (-1)

static const char *MSG_ERROR_POKETEXT_INSTALL = "error: escribir_memoria fallo al instalar el breakpoint";
static const char *MSG_ERROR_POKETEXT_RESTORE = "error: escribir_memoria fallo al restaurar la instruccion";

int poner_breakpoint(pid_t pid, uint64_t direccion, breakpoint_t *breakpoint) {
  if (leer_memoria(pid, direccion, &breakpoint->palabra_original, TAMANO_PALABRA) != EXIT_SUCCESS) {
    return EXIT_FAILURE;
  }

  /* En x86 el orden de bytes es little-endian: el byte menos significativo de
   * cada palabra es el primero en memoria, o sea el byte de la instruccion en
   * 'direccion'. Se reemplaza ese byte con el opcode INT3 dejando intacto el
   * resto de la palabra. */
  long trampa = (breakpoint->palabra_original & ~MASCARA_UN_BYTE) | CODIGO_INT3;
  if (escribir_memoria(pid, direccion, &trampa, TAMANO_PALABRA) != EXIT_SUCCESS) {
    perror(MSG_ERROR_POKETEXT_INSTALL);
    return EXIT_FAILURE;
  }

  return EXIT_SUCCESS;
}

int sacar_breakpoint(pid_t pid, const breakpoint_t *breakpoint) {
  if (escribir_memoria(pid, breakpoint->direccion, &breakpoint->palabra_original, TAMANO_PALABRA) != EXIT_SUCCESS) {
    perror(MSG_ERROR_POKETEXT_RESTORE);
    return EXIT_FAILURE;
  }

  return EXIT_SUCCESS;
}
