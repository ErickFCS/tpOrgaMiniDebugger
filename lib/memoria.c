#include "memoria.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/types.h>

#define TAMANO_PALABRA   sizeof(long)
#define MASCARA_REDONDEO (TAMANO_PALABRA - 1)
#define CERO_BYTES       0
#define INDICE_INICIAL   0
#define RESET_ERRNO      0
#define ERROR_SYSCALL    (-1)

static const char *MSG_ERROR_PEEKTEXT = "error: ptrace PEEKTEXT fallo al leer la memoria";
static const char *MSG_ERROR_POKETEXT = "error: ptrace POKETEXT fallo al escribir la memoria";
static const char *MSG_ERROR_MALLOC = "error: fallo la asignacion de memoria para las palabras";

/* Una palabra de memoria a modificar: 'direccion' es la direccion de la
 * palabra alineada, 'original' su contenido antes de escribir,
 * 'desplazamiento' el primer byte de la palabra que se cambia, 'tamano' la
 * cantidad de bytes a cambiar en ella y 'offset_datos' la posicion de esos
 * bytes dentro de los datos del usuario. */
typedef struct palabra {
  uint64_t direccion;
  long original;
  size_t desplazamiento;
  size_t tamano;
  size_t offset_datos;
} palabra_t;

/* Pre: 'tamano' es mayor que cero.
 * Post: devuelve la cantidad de palabras que abarca una escritura de 'tamano'
 *       bytes que comienza en el desplazamiento 'inicial' de una palabra. */
static size_t cantidad_palabras(size_t inicial, size_t tamano) {
  return (inicial + tamano + MASCARA_REDONDEO) / TAMANO_PALABRA;
}

/* Pre: 'pid' es un proceso trazado detenido; 'direccion' es el inicio de una
 *      palabra en su memoria; 'palabra' no es NULL.
 * Post: guarda la palabra leida en '*palabra' y devuelve EXIT_SUCCESS, o
 *       EXIT_FAILURE si ptrace falla. */
static int leer_palabra(pid_t pid, uint64_t direccion, long *palabra) {
  errno = RESET_ERRNO;
  long leida = ptrace(PTRACE_PEEKTEXT, pid, (void *)direccion, NULL);

  if (leida == ERROR_SYSCALL && errno != RESET_ERRNO) {
    perror(MSG_ERROR_PEEKTEXT);
    return EXIT_FAILURE;
  }

  *palabra = leida;
  return EXIT_SUCCESS;
}

/* Pre: 'pid' es un proceso trazado detenido; 'direccion' es el inicio de una
 *      palabra en su memoria.
 * Post: escribe 'valor' en esa direccion y devuelve EXIT_SUCCESS, o
 *       EXIT_FAILURE si ptrace falla; si el proceso ya no existe (ESRCH)
 *       devuelve EXIT_SUCCESS porque no hay nada que restaurar. */
static int escribir_palabra(pid_t pid, uint64_t direccion, long valor) {
  if (ptrace(PTRACE_POKETEXT, pid, (void *)direccion, (void *)valor) == ERROR_SYSCALL) {
    if (errno == ESRCH) {
      return EXIT_SUCCESS;
    }
    perror(MSG_ERROR_POKETEXT);
    return EXIT_FAILURE;
  }

  return EXIT_SUCCESS;
}

/* Pre: 'pid' es un proceso trazado detenido; 'direccion' apunta a cualquier
 *      byte de su memoria; 'salida' aguanta al menos 'restantes' bytes;
 *      'bytes_leidos' no es NULL.
 * Post: copia a 'salida' los bytes de la palabra que contiene 'direccion' sin
 *       pasar de 'restantes', guarda la cantidad copiada en '*bytes_leidos' y
 *       devuelve EXIT_SUCCESS, o EXIT_FAILURE si la lectura falla. */
static int leer_fragmento(pid_t pid, uint64_t direccion, unsigned char *salida, size_t restantes, size_t *bytes_leidos) {
  uint64_t direccion_palabra = direccion & ~(uint64_t)MASCARA_REDONDEO;
  size_t desplazamiento = (size_t)(direccion - direccion_palabra);
  size_t fragmento = TAMANO_PALABRA - desplazamiento;
  long palabra;

  if (fragmento > restantes) {
    fragmento = restantes;
  }
  if (leer_palabra(pid, direccion_palabra, &palabra) != EXIT_SUCCESS) {
    return EXIT_FAILURE;
  }

  memcpy(salida, (const unsigned char *)&palabra + desplazamiento, fragmento);
  *bytes_leidos = fragmento;
  return EXIT_SUCCESS;
}

int leer_memoria(pid_t pid, uint64_t direccion, void *buffer, size_t tamano) {
  unsigned char *salida = buffer;
  size_t leidos = CERO_BYTES;
  int resultado = EXIT_SUCCESS;

  while (leidos < tamano && resultado == EXIT_SUCCESS) {
    size_t fragmento = CERO_BYTES;
    resultado = leer_fragmento(pid, direccion + leidos, salida + leidos, tamano - leidos, &fragmento);
    leidos += fragmento;
  }
  return resultado;
}

/* Pre: 'palabras' apunta a 'cantidad' elementos validos; 'primera_palabra' es
 *      la direccion alineada de la primera; 'inicial' es el desplazamiento
 *      del primer byte dentro de esa palabra; 0 < 'inicial' + 'tamano'.
 * Post: completa cada elemento con la direccion de su palabra, su
 *       desplazamiento, la cantidad de bytes que ocupa y la posicion de esos
 *       bytes dentro de los datos. */
static void configurar_palabras(palabra_t *palabras, size_t cantidad, uint64_t primera_palabra, size_t inicial, size_t tamano) {
  size_t escritos = CERO_BYTES;

  for (size_t i = INDICE_INICIAL; i < cantidad; i++) {
    palabras[i].direccion = primera_palabra + (i * TAMANO_PALABRA);
    palabras[i].desplazamiento = (i == INDICE_INICIAL) ? inicial : CERO_BYTES;
    palabras[i].tamano = TAMANO_PALABRA - palabras[i].desplazamiento;
    if (palabras[i].tamano > tamano - escritos) {
      palabras[i].tamano = tamano - escritos;
    }
    palabras[i].offset_datos = escritos;
    escritos += palabras[i].tamano;
  }
}

/* Pre: 'pid' es un proceso trazado detenido; 'palabras' apunta a 'cantidad'
 *      elementos validos.
 * Post: guarda en 'original' de cada elemento el contenido actual de su
 *       palabra. Devuelve EXIT_SUCCESS si todas las lecturas salieron bien,
 *       o EXIT_FAILURE si alguna fallo. */
static int leer_palabras_originales(pid_t pid, palabra_t *palabras, size_t cantidad) {
  size_t i = INDICE_INICIAL;
  int resultado = EXIT_SUCCESS;

  while (i < cantidad && resultado == EXIT_SUCCESS) {
    resultado = leer_palabra(pid, palabras[i].direccion, &palabras[i].original);
    i++;
  }
  return resultado;
}

/* Pre: 'pid' es un proceso trazado detenido; 'palabras' apunta a 'cantidad'
 *      elementos con 'original' ya cargado.
 * Post: restaura el 'original' de cada palabra en la memoria de 'pid', de la
 *       ultima a la primera. */
static void restaurar_palabras(pid_t pid, const palabra_t *palabras, size_t cantidad) {
  size_t i = cantidad;

  while (i > INDICE_INICIAL) {
    i--;
    escribir_palabra(pid, palabras[i].direccion, palabras[i].original);
  }
}

/* Pre: 'pid' es un proceso trazado detenido; 'palabras' apunta a 'cantidad'
 *      elementos con 'original' ya cargado; 'datos' aguanta todos los bytes
 *      que cubren las palabras.
 * Post: escribe los bytes de 'datos' sobre las palabras; si una escritura
 *       falla restaura las ya escritas. Devuelve EXIT_SUCCESS o
 *       EXIT_FAILURE. */
static int aplicar_palabras(pid_t pid, const palabra_t *palabras, size_t cantidad, const unsigned char *datos) {
  size_t i = INDICE_INICIAL;
  int resultado = EXIT_SUCCESS;

  while (i < cantidad && resultado == EXIT_SUCCESS) {
    unsigned char bytes[TAMANO_PALABRA];
    long modificada;

    memcpy(bytes, &palabras[i].original, TAMANO_PALABRA);
    memcpy(&bytes[palabras[i].desplazamiento], datos + palabras[i].offset_datos,
           palabras[i].tamano);
    memcpy(&modificada, bytes, TAMANO_PALABRA);

    if (escribir_palabra(pid, palabras[i].direccion, modificada) != EXIT_SUCCESS) {
      restaurar_palabras(pid, palabras, i);
      resultado = EXIT_FAILURE;
    }
    i++;
  }
  return resultado;
}

int escribir_memoria(pid_t pid, uint64_t direccion, const void *datos, size_t tamano) {
  if (tamano == CERO_BYTES) {
    return EXIT_SUCCESS;
  }

  uint64_t primera_palabra = direccion & ~(uint64_t)MASCARA_REDONDEO;
  size_t inicial = (size_t)(direccion - primera_palabra);
  size_t cantidad = cantidad_palabras(inicial, tamano);
  palabra_t *palabras = malloc(cantidad * sizeof(*palabras));

  if (palabras == NULL) {
    perror(MSG_ERROR_MALLOC);
    return EXIT_FAILURE;
  }

  configurar_palabras(palabras, cantidad, primera_palabra, inicial, tamano);
  int resultado = leer_palabras_originales(pid, palabras, cantidad);
  if (resultado == EXIT_SUCCESS) {
    resultado = aplicar_palabras(pid, palabras, cantidad,
                                 (const unsigned char *)datos);
  }

  free(palabras);
  return resultado;
}
