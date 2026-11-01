#ifndef MEMORIA_H
#define MEMORIA_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* Pre: 'pid' es un proceso trazado detenido; 'direccion' apunta a cualquier
 *      byte de su memoria; 'buffer' aguanta 'tamano' bytes.
 * Post: copia 'tamano' bytes de la memoria de 'pid' a 'buffer'. Devuelve
 *       EXIT_SUCCESS o EXIT_FAILURE si ptrace falla. */
int leer_memoria(pid_t pid, uint64_t direccion, void *buffer, size_t tamano);

/* Pre: 'pid' es un proceso trazado detenido; 'direccion' apunta a cualquier
 *      byte de su memoria; 'datos' aguanta 'tamano' bytes.
 * Post: escribe 'tamano' bytes de 'datos' en la memoria de 'pid'. Devuelve
 *       EXIT_SUCCESS o EXIT_FAILURE si ptrace falla. */
int escribir_memoria(pid_t pid, uint64_t direccion, const void *datos, size_t tamano);

#endif
