#include "trazado.h"

#include <asm-generic/errno-base.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#include "breakpoints.h"
#include "memoria.h"

#define RUTA_OBJETIVO        "./Bomba"
#define NOMBRE_OBJETIVO      "Bomba"
#define FORMATO_RUTA_MAPS    "/proc/%d/maps"
#define FORMATO_CAMPOS_MAPS  "%lx-%lx %7s"
#define MODO_LECTURA_ARCHIVO "r"

#define LARGO_RUTA         32
#define LARGO_MAXIMO_LINEA 512
#define LARGO_PERMISOS     8
#define CAMPOS_MAPS_LEIDOS 3

#define RETROCESO_DIRECCION 1
#define CANTIDAD_DESAFIOS   6

#define CERO_BYTES             0
#define INDICE_INICIAL         0
#define SIN_SENAL              0
#define VALOR_INICIAL_BASE     0ULL
#define VALOR_INICIAL_CONTADOR 0UL
#define ERROR_SYSCALL          (-1)

#define OFFSET_FASE_1 0x176eULL
#define OFFSET_FASE_2 0x17c8ULL
#define OFFSET_FASE_3 0x182fULL
#define OFFSET_FASE_4 0x18aeULL
#define OFFSET_FASE_5 0x1911ULL
#define OFFSET_FASE_6 0x195fULL

/* Offset del int esperado dentro de la stack en las fases de entero. */
#define OFFSET_STACK_ENTERO 0x44ULL
/* Offset del float esperado dentro de la stack en la fase 2. */
#define OFFSET_STACK_FLOAT_FASE_2 0x48ULL
/* Offset del float esperado dentro de la stack en la fase 6. */
#define OFFSET_STACK_FLOAT_FASE_6 0x4cULL
/* Desplazamiento del float de xmm3 dentro de xmm_space en la fase 2. */
#define OFFSET_XMM_FASE_2 12
/* Desplazamiento del float de xmm4 dentro de xmm_space en la fase 6. */
#define OFFSET_XMM_FASE_6 16

static const char *MSG_ERROR_GETREGS = "error: ptrace GETREGS fallo al leer los registros";
static const char *MSG_ERROR_SETREGS = "error: ptrace SETREGS fallo al escribir los registros";
static const char *MSG_ERROR_GETFPREGS = "error: ptrace GETFPREGS fallo al leer los registros";
static const char *MSG_ERROR_CONT = "error: ptrace CONT fallo al reanudar el proceso objetivo";
static const char *MSG_ERROR_DETACH = "error: ptrace DETACH fallo al desprenderse del hijo";
static const char *MSG_ERROR_TRACEME = "error: ptrace TRACEME fallo en el proceso hijo";
static const char *MSG_ERROR_EXECL = "error: execl fallo al ejecutar el binario objetivo";
static const char *MSG_ERROR_WAITPID_PAUSA = "error: waitpid fallo al esperar una pausa del hijo";
static const char *MSG_ERROR_WAITPID_ARRANQUE = "error: waitpid fallo al esperar el arranque del hijo";
static const char *MSG_ERROR_RUTA_MAPS = "error: fallo al construir la ruta /proc/<pid>/maps\n";
static const char *MSG_ERROR_MAPS_ABRIR = "error: fallo al abrir el mapa de memoria";
static const char *MSG_ERROR_BINARIO_NO_ENCONTRADO = "error: el binario '%s' no esta en el mapa '%s'\n";
static const char *MSG_ERROR_TRAMPA_INESPERADA = "error: trampa inesperada en la direccion 0x%lx\n";
static const char *MSG_ERROR_FIN_SALIDA = "error: el proceso objetivo finalizo inesperadamente con codigo de salida %d\n";
static const char *MSG_ERROR_FIN_SENAL = "error: el proceso objetivo finalizo por la señal fatal %d\n";
static const char *MSG_ERROR_FIN_DETENIDO = "error: el proceso objetivo quedo detenido en un estado de cual no se puede reanudar\n";

/* Resuelve el desafio 1: escribe en la stack el int que espera en r15. */
static int operacion_desafio_1(pid_t pid, const breakpoint_t *bp);

/* Resuelve el desafio 2: escribe en la stack el float de xmm0. */
static int operacion_desafio_2(pid_t pid, const breakpoint_t *bp);

/* Resuelve el desafio 3: escribe en la stack el int que espera en rbx. */
static int operacion_desafio_3(pid_t pid, const breakpoint_t *bp);

/* Resuelve el desafio 4: copia de rsi a rdi el puntero al string esperado. */
static int operacion_desafio_4(pid_t pid, const breakpoint_t *bp);

/* Resuelve el desafio 5: escribe en la stack el int que espera en rbx. */
static int operacion_desafio_5(pid_t pid, const breakpoint_t *bp);

/* Resuelve el desafio 6: escribe en la stack el float de xmm0. */
static int operacion_desafio_6(pid_t pid, const breakpoint_t *bp);

/* Un desafio del objetivo: el offset de su punto de intercepcion respecto de
 * la base del programa y la operacion que lo resuelve. */
typedef struct desafio {
  uint64_t offset;
  int (*operacion)(pid_t pid, const breakpoint_t *bp);
} desafio_t;

/* Tabla de los desafios del objetivo, en orden de aparicion. */
static const desafio_t DESAFIOS[CANTIDAD_DESAFIOS] = {
    {OFFSET_FASE_1, operacion_desafio_1},
    {OFFSET_FASE_2, operacion_desafio_2},
    {OFFSET_FASE_3, operacion_desafio_3},
    {OFFSET_FASE_4, operacion_desafio_4},
    {OFFSET_FASE_5, operacion_desafio_5},
    {OFFSET_FASE_6, operacion_desafio_6},
};

/* Breakpoints instalados hasta el momento, en orden de desafio. */
static breakpoint_t breakpoints[CANTIDAD_DESAFIOS];

/* Pre: 'pid' es un proceso trazado detenido; 'registros' no es NULL.
 * Post: guarda en '*registros' los registros de proposito general de 'pid'.
 *       Devuelve EXIT_SUCCESS o EXIT_FAILURE si ptrace falla. */
static int leer_registro(pid_t pid, struct user_regs_struct *registros) {
  if (ptrace(PTRACE_GETREGS, pid, NULL, registros) == ERROR_SYSCALL) {
    perror(MSG_ERROR_GETREGS);
    return EXIT_FAILURE;
  }

  return EXIT_SUCCESS;
}

/* Pre: 'pid' es un proceso trazado detenido; 'registros' apunta a un
 *      conjunto de registros valido.
 * Post: escribe '*registros' como registros de proposito general de 'pid'.
 *       Devuelve EXIT_SUCCESS o EXIT_FAILURE si ptrace falla. */
static int escribir_registro(pid_t pid, const struct user_regs_struct *registros) {
  if (ptrace(PTRACE_SETREGS, pid, NULL, (void *)registros) == ERROR_SYSCALL) {
    perror(MSG_ERROR_SETREGS);
    return EXIT_FAILURE;
  }

  return EXIT_SUCCESS;
}

/* Pre: 'pid' es un proceso trazado detenido; 'registros' no es NULL.
 * Post: guarda en '*registros' los registros de punto flotante de 'pid'.
 *       Devuelve EXIT_SUCCESS o EXIT_FAILURE si ptrace falla. */
static int leer_registro_punto_flotante(pid_t pid, struct user_fpregs_struct *registros) {
  if (ptrace(PTRACE_GETFPREGS, pid, NULL, registros) == ERROR_SYSCALL) {
    perror(MSG_ERROR_GETFPREGS);
    return EXIT_FAILURE;
  }

  return EXIT_SUCCESS;
}

static int operacion_desafio_1(pid_t pid, const breakpoint_t *bp) {
  (void)bp;
  struct user_regs_struct registros;

  if (leer_registro(pid, &registros) != EXIT_SUCCESS) {
    return EXIT_FAILURE;
  }

  int valor = (int)registros.r15;
  return escribir_memoria(pid, registros.rsp + OFFSET_STACK_ENTERO, &valor, sizeof(int));
}

static int operacion_desafio_2(pid_t pid, const breakpoint_t *bp) {
  (void)bp;
  struct user_regs_struct registros;
  struct user_fpregs_struct registros_fp;

  if (leer_registro(pid, &registros) != EXIT_SUCCESS || leer_registro_punto_flotante(pid, &registros_fp) != EXIT_SUCCESS) {
    return EXIT_FAILURE;
  }

  float valor;
  memcpy(&valor, &registros_fp.xmm_space[OFFSET_XMM_FASE_2], sizeof(float));
  return escribir_memoria(pid, registros.rsp + OFFSET_STACK_FLOAT_FASE_2, &valor, sizeof(float));
}

static int operacion_desafio_3(pid_t pid, const breakpoint_t *bp) {
  (void)bp;
  struct user_regs_struct registros;

  if (leer_registro(pid, &registros) != EXIT_SUCCESS) {
    return EXIT_FAILURE;
  }

  int valor = (int)registros.rbx;
  return escribir_memoria(pid, registros.rsp + OFFSET_STACK_ENTERO, &valor, sizeof(int));
}

static int operacion_desafio_4(pid_t pid, const breakpoint_t *bp) {
  (void)bp;
  struct user_regs_struct registros;

  if (leer_registro(pid, &registros) != EXIT_SUCCESS) {
    return EXIT_FAILURE;
  }

  memcpy(&registros.rdi, &registros.rsi, sizeof(uint32_t));
  return escribir_registro(pid, &registros);
}

static int operacion_desafio_5(pid_t pid, const breakpoint_t *bp) {
  (void)bp;
  struct user_regs_struct registros;

  if (leer_registro(pid, &registros) != EXIT_SUCCESS) {
    return EXIT_FAILURE;
  }

  int valor = (int)registros.rbx;
  return escribir_memoria(pid, registros.rsp + OFFSET_STACK_ENTERO, &valor, sizeof(int));
}

static int operacion_desafio_6(pid_t pid, const breakpoint_t *bp) {
  (void)bp;
  struct user_regs_struct registros;
  struct user_fpregs_struct registros_fp;

  if (leer_registro(pid, &registros) != EXIT_SUCCESS || leer_registro_punto_flotante(pid, &registros_fp) != EXIT_SUCCESS) {
    return EXIT_FAILURE;
  }

  float valor;
  memcpy(&valor, &registros_fp.xmm_space[OFFSET_XMM_FASE_6], sizeof(float));
  return escribir_memoria(pid, registros.rsp + OFFSET_STACK_FLOAT_FASE_6, &valor, sizeof(float));
}

/* Pre: 'linea' es una linea valida del archivo maps; 'permisos' aloja 8
 *      bytes.
 * Post: devuelve la direccion de inicio del mapeo si la linea corresponde al
 *       objetivo; 0 en caso contrario. */
static uint64_t parsear_inicio_mapeo(const char *linea) {
  uint64_t inicio = VALOR_INICIAL_BASE;
  uint64_t fin;
  char permisos[LARGO_PERMISOS];

  if (strstr(linea, NOMBRE_OBJETIVO) != NULL) {
    if (sscanf(linea, FORMATO_CAMPOS_MAPS, &inicio, &fin, permisos) !=
        CAMPOS_MAPS_LEIDOS) {
      inicio = VALOR_INICIAL_BASE;
    }
  }
  return inicio;
}

/* Pre: 'archivo' es un archivo maps de /proc abierto para lectura.
 * Post: devuelve la direccion base del primer mapeo del objetivo; 0 si no
 *       esta en el archivo. */
static uint64_t buscar_base(FILE *archivo) {
  char linea[LARGO_MAXIMO_LINEA];
  uint64_t base = VALOR_INICIAL_BASE;

  while (base == VALOR_INICIAL_BASE && fgets(linea, sizeof(linea), archivo) != NULL) {
    base = parsear_inicio_mapeo(linea);
  }
  return base;
}

/* Pre: 'pid' es el identificador de un proceso vivo; 'base' no es NULL.
 * Post: busca en /proc/<pid>/maps y guarda en '*base' la direccion donde el
 *       proceso cargo el binario objetivo. Devuelve EXIT_SUCCESS si lo
 *       encontro, o EXIT_FAILURE si fallo la lectura del archivo o el binario
 *       no aparece en el mapa. */
int direccion_base(pid_t pid, uint64_t *base) {
  char ruta[LARGO_RUTA];
  int escritos = snprintf(ruta, sizeof(ruta), FORMATO_RUTA_MAPS, pid);

  if (escritos < CERO_BYTES || (size_t)escritos >= sizeof(ruta)) {
    fprintf(stderr, MSG_ERROR_RUTA_MAPS);
    return EXIT_FAILURE;
  }

  FILE *archivo = fopen(ruta, MODO_LECTURA_ARCHIVO);
  if (archivo == NULL) {
    perror(MSG_ERROR_MAPS_ABRIR);
    return EXIT_FAILURE;
  }

  *base = buscar_base(archivo);
  fclose(archivo);

  if (*base == VALOR_INICIAL_BASE) {
    fprintf(stderr, MSG_ERROR_BINARIO_NO_ENCONTRADO, RUTA_OBJETIVO, ruta);
    return EXIT_FAILURE;
  }

  return EXIT_SUCCESS;
}

/* Pre: 'pid' es un proceso trazado detenido; 'base' es la direccion base del
 *      programa objetivo en su memoria; 'instalados' no es NULL.
 * Post: instala los breakpoints de los desafios en el proceso 'pid' a partir
 *       de 'base' y guarda en '*instalados' la cantidad efectivamente
 *       instalada. Devuelve EXIT_SUCCESS si se instalaron todos, o
 *       EXIT_FAILURE si alguno fallo. */
int poner_breakpoints(pid_t pid, uint64_t base, size_t *instalados) {
  size_t puestos = INDICE_INICIAL;
  int resultado = EXIT_SUCCESS;

  while (puestos < CANTIDAD_DESAFIOS && resultado == EXIT_SUCCESS) {
    breakpoints[puestos].direccion = base + DESAFIOS[puestos].offset;
    breakpoints[puestos].operacion = DESAFIOS[puestos].operacion;
    resultado = poner_breakpoint(pid, breakpoints[puestos].direccion,
                                 &breakpoints[puestos]);
    puestos++;
  }

  *instalados = puestos;
  return resultado;
}

/* Pre: 'pid' es un proceso trazado; 'instalados' es la cantidad de
 *      breakpoints instalados con poner_breakpoints.
 * Post: restaura la instruccion original de cada breakpoint instalado.
 *       Devuelve EXIT_SUCCESS si se restauraron todos, o EXIT_FAILURE si
 *       alguno fallo. */
int sacar_breakpoints(pid_t pid, size_t instalados) {
  size_t sacados = INDICE_INICIAL;
  int resultado = EXIT_SUCCESS;

  while (sacados < instalados && resultado == EXIT_SUCCESS) {
    resultado = sacar_breakpoint(pid, &breakpoints[sacados]);
    sacados++;
  }
  return resultado;
}

/* Pre: 'instalados' es la cantidad de breakpoints cargados en el vector.
 * Post: devuelve el breakpoint cuya direccion coincide con
 *       'direccion_trampa' o con el byte anterior; NULL si no existe. */
static breakpoint_t *buscar_breakpoint(uint64_t direccion_trampa, size_t instalados) {
  size_t i = INDICE_INICIAL;

  while (i < instalados &&
         breakpoints[i].direccion != direccion_trampa &&
         breakpoints[i].direccion != direccion_trampa + RETROCESO_DIRECCION) {
    i++;
  }

  if (i == instalados) {
    return NULL;
  }
  return &breakpoints[i];
}

/* Pre: 'pid' es un proceso trazado detenido en la trampa de un breakpoint;
 *      'direccion' es el breakpoint recien alcanzado.
 * Post: retrocede RIP a 'direccion' para que se ejecute la instruccion
 *       original oculta. Devuelve EXIT_SUCCESS o EXIT_FAILURE. */
static int rebobinar_instruccion(pid_t pid, uint64_t direccion) {
  struct user_regs_struct registros;

  if (leer_registro(pid, &registros) != EXIT_SUCCESS) {
    return EXIT_FAILURE;
  }

  registros.rip = direccion;
  return escribir_registro(pid, &registros);
}

/* Pre: 'pid' es un proceso trazado detenido en la trampa de 'breakpoint'.
 * Post: ejecuta la operacion del breakpoint, restaura la instruccion
 *       original y rebobina RIP. Devuelve EXIT_SUCCESS o EXIT_FAILURE. */
static int manejar_breakpoint(pid_t pid, breakpoint_t *breakpoint) {
  if (breakpoint->operacion(pid, breakpoint) != EXIT_SUCCESS) {
    return EXIT_FAILURE;
  }
  if (sacar_breakpoint(pid, breakpoint) != EXIT_SUCCESS) {
    return EXIT_FAILURE;
  }
  return rebobinar_instruccion(pid, breakpoint->direccion);
}

/* Pre: 'pid' es un proceso trazado; 'senal' es la señal a reenviarle al
 *      reanudarlo; 0 reanuda sin entregar ninguna señal.
 * Post: reanuda la ejecucion de 'pid' entregandole 'senal'. Devuelve
 *       EXIT_SUCCESS o EXIT_FAILURE si ptrace falla. */
int continuar(pid_t pid, int senal) {
  if (ptrace(PTRACE_CONT, pid, NULL, (void *)(long)senal) == ERROR_SYSCALL) {
    perror(MSG_ERROR_CONT);
    return EXIT_FAILURE;
  }

  return EXIT_SUCCESS;
}

/* Pre: 'pid' es el identificador de un proceso trazado por este proceso.
 * Post: se desprende de 'pid' dejandolo seguir sin trazado; no hace nada si
 *       el proceso ya finalizo. */
void liberar_hijo(pid_t pid) {
  if (ptrace(PTRACE_DETACH, pid, NULL, NULL) == ERROR_SYSCALL &&
      errno != ESRCH) {
    perror(MSG_ERROR_DETACH);
  }
  errno = CERO_BYTES;
}

/* Pre: 'status' es un valor de estado de espera valido de waitpid.
 * Post: imprime en stderr el detalle de la finalizacion inesperada del
 *       proceso trazado descripta por 'status'. Devuelve siempre
 *       EXIT_FAILURE. */
int reportar_finalizacion_inesperada(int status) {
  if (WIFEXITED(status)) {
    fprintf(stderr, MSG_ERROR_FIN_SALIDA, WEXITSTATUS(status));
  } else if (WIFSIGNALED(status)) {
    fprintf(stderr, MSG_ERROR_FIN_SENAL, WTERMSIG(status));
  } else {
    fprintf(stderr, MSG_ERROR_FIN_DETENIDO);
  }
  return EXIT_FAILURE;
}

/* Pre: 'status' es un valor de estado de espera valido de waitpid.
 * Post: devuelve 1 si el estado corresponde a una detencion del proceso por
 *       SIGTRAP, o 0 en caso contrario. */
int es_sigtrap(int status) {
  return WIFSTOPPED(status) && WSTOPSIG(status) == SIGTRAP;
}

/* Pre: 'pid' es el identificador de un proceso hijo; 'status' no es NULL.
 * Post: espera un cambio de estado de 'pid', reintentando ante EINTR, y
 *       guarda el estado en '*status'. Devuelve EXIT_SUCCESS o EXIT_FAILURE
 *       si waitpid fallo por otra causa. */
int esperar_pausa(pid_t pid, int *status) {
  int resultado = EXIT_SUCCESS;

  while (resultado == EXIT_SUCCESS && waitpid(pid, status, 0) == ERROR_SYSCALL) {
    if (errno != EINTR) {
      perror(MSG_ERROR_WAITPID_PAUSA);
      resultado = EXIT_FAILURE;
    }
    errno = CERO_BYTES;
  }

  return resultado;
}

/* Pre: 'pid' es el identificador de un proceso trazado por este proceso.
 * Post: espera hasta que 'pid' se detenga por SIGTRAP, reenviando al proceso
 *       cualquier otra señal que lo detenga. Devuelve EXIT_SUCCESS si se
 *       alcanzo un SIGTRAP, o EXIT_FAILURE si el proceso finalizo o fallo la
 *       espera. */
int esperar_breakpoint(pid_t pid) {
  int status;
  int encontrado = 0;

  while (!encontrado) {
    if (esperar_pausa(pid, &status) != EXIT_SUCCESS) {
      return EXIT_FAILURE;
    }
    if (es_sigtrap(status)) {
      encontrado = 1;
    } else if (WIFSTOPPED(status)) {
      if (continuar(pid, WSTOPSIG(status)) != EXIT_SUCCESS) {
        return EXIT_FAILURE;
      }
    } else {
      return reportar_finalizacion_inesperada(status);
    }
  }

  return EXIT_SUCCESS;
}

/* Pre: 'pid' es un proceso trazado detenido tras agotar sus breakpoints.
 * Post: reanuda al proceso ante cada detencion hasta su finalizacion.
 *       Devuelve EXIT_SUCCESS si finalizo, EXIT_FAILURE si fallo la espera. */
static int esperar_final(pid_t pid) {
  int status;
  int resultado = esperar_pausa(pid, &status);

  while (resultado == EXIT_SUCCESS && !WIFEXITED(status) &&
         !WIFSIGNALED(status)) {
    if (WIFSTOPPED(status)) {
      resultado = continuar(pid, SIN_SENAL);
    }
    if (resultado == EXIT_SUCCESS) {
      resultado = esperar_pausa(pid, &status);
    }
  }
  return resultado;
}

/* Pre: 'pid' es un proceso trazado detenido en la trampa de un breakpoint
 *      instalado; 'direccion_trampa' es RIP - 1; 'resueltos' no es NULL.
 * Post: incrementa '*resueltos', resuelve el breakpoint alcanzado y reanuda
 *       al proceso sin señal. Devuelve EXIT_SUCCESS, o EXIT_FAILURE si el
 *       breakpoint no existe o su resolucion fallo. */
static int procesar_trampa(pid_t pid, uint64_t direccion_trampa, size_t instalados, size_t *resueltos) {
  breakpoint_t *breakpoint = buscar_breakpoint(direccion_trampa, instalados);

  if (breakpoint == NULL) {
    fprintf(stderr, MSG_ERROR_TRAMPA_INESPERADA,
            (unsigned long)direccion_trampa);
    return EXIT_FAILURE;
  }

  (*resueltos)++;
  if (manejar_breakpoint(pid, breakpoint) != EXIT_SUCCESS) {
    return EXIT_FAILURE;
  }

  return continuar(pid, SIN_SENAL);
}

/* Pre: 'pid' es un proceso trazado; 'instalados' es la cantidad de
 *      breakpoints instalados con poner_breakpoints.
 * Post: intercepta y resuelve cada breakpoint instalado, y luego espera la
 *       finalizacion del proceso. Devuelve EXIT_SUCCESS si todo salio bien,
 *       o EXIT_FAILURE si alguna trampa o espera fallo. */
int manejar_breakpoints(pid_t pid, size_t instalados) {
  size_t resueltos = INDICE_INICIAL;
  int resultado = EXIT_SUCCESS;

  while (resultado == EXIT_SUCCESS && resueltos < instalados) {
    struct user_regs_struct registros;

    if (esperar_breakpoint(pid) != EXIT_SUCCESS) {
      resultado = EXIT_FAILURE;
    } else if (leer_registro(pid, &registros) != EXIT_SUCCESS) {
      resultado = EXIT_FAILURE;
    } else {
      resultado = procesar_trampa(pid, registros.rip - RETROCESO_DIRECCION,
                                  instalados, &resueltos);
    }
  }

  if (resultado == EXIT_SUCCESS) {
    esperar_final(pid);
  }
  return resultado;
}

/* Pre: 'pid' es el hijo trazado y aun vivo; su proximo evento es el SIGTRAP
 *      del exec o su finalizacion.
 * Post: espera el primer evento del hijo y reporta cualquier finalizacion
 *       inesperada. Devuelve EXIT_SUCCESS si se detuvo por SIGTRAP, o
 *       EXIT_FAILURE en cualquier otro caso. */
static int esperar_inicio(pid_t pid) {
  int status;

  if (waitpid(pid, &status, 0) == ERROR_SYSCALL) {
    perror(MSG_ERROR_WAITPID_ARRANQUE);
    return EXIT_FAILURE;
  }
  if (!es_sigtrap(status)) {
    return reportar_finalizacion_inesperada(status);
  }

  return EXIT_SUCCESS;
}

int rutina_hijo(void) {
  if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) == ERROR_SYSCALL) {
    perror(MSG_ERROR_TRACEME);
    return EXIT_FAILURE;
  }
  execl(RUTA_OBJETIVO, RUTA_OBJETIVO, (char *)NULL);
  perror(MSG_ERROR_EXECL);
  return EXIT_FAILURE;
}

/* Pre: 'pid' es el identificador del hijo ya trazado y vivo.
 * Post: espera su arranque, instala los breakpoints de los desafios, los
 *       intercepta y resuelve uno por uno, y espera su finalizacion.
 *       Devuelve EXIT_SUCCESS si todo salio bien, o EXIT_FAILURE y deja el
 *       hijo liberado si algo fallo. */
int rutina_observador(pid_t pid) {
  uint64_t base;
  size_t instalados = INDICE_INICIAL;
  int resultado = esperar_inicio(pid);

  if (resultado == EXIT_SUCCESS) {
    resultado = direccion_base(pid, &base);
  }
  if (resultado == EXIT_SUCCESS) {
    resultado = poner_breakpoints(pid, base, &instalados);
  }
  if (resultado == EXIT_SUCCESS) {
    resultado = continuar(pid, SIN_SENAL);
  }
  if (resultado == EXIT_SUCCESS) {
    resultado = manejar_breakpoints(pid, instalados);
  }

  if (resultado == EXIT_FAILURE) {
    sacar_breakpoints(pid, instalados);
    liberar_hijo(pid);
  }

  return resultado;
}
