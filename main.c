#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#define TARGET_PATH "./Bomba"
#define TARGET_NAME "Bomba"
#define MAPS_PATH_FORMAT "/proc/%d/maps"
#define MAPS_FIELDS_FORMAT "%lx-%lx %7s"

#define FILE_READ_MODE "r"

#define PATH_LENGTH 20
#define LINE_MAX_LENGTH 512
#define PERMISSIONS_LENGTH 8
#define MAPS_FIELDS_READ 3

#define BYTE_MASK 0xffL
#define INT3_OPCODE 0xccL

#define NO_SIGNAL 0
#define ADDRESS_BACKSTEP 1

#define PROGRAM_INDEX 1
#define CHALLENGE_COUNT 6

#define FOPEN_MAPS_ERROR "fopen " MAPS_PATH_FORMAT

#define MAPS_PATH_ERROR "error: cannot build maps path\n"
#define BASE_NOT_FOUND_ERROR "error: could not find %s in %s\n"

#define PEEKTEXT_ERROR "PTRACE_PEEKTEXT"
#define POKETEXT_ERROR "PTRACE_POKETEXT"
#define POKETEXT_RESTORE_ERROR "PTRACE_POKETEXT (restore)"
#define SINGLESTEP_ERROR "PTRACE_SINGLESTEP"
#define CONT_ERROR "PTRACE_CONT"
#define DETACH_ERROR "PTRACE_DETACH"
#define GETREGS_ERROR "PTRACE_GETREGS"
#define SETREGS_ERROR "PTRACE_SETREGS"
#define TRACEME_ERROR "PTRACE_TRACEME"
#define EXECV_ERROR "execv"
#define WAITPID_ERROR "waitpid"
#define FORK_ERROR "fork"

#define EXITED_ERROR "error: child exited with code %d\n"
#define SIGNALED_ERROR "error: child killed by signal %d\n"
#define STALLED_ERROR "error: child stopped and could not be resumed\n"

#define UNMAPPED_ERROR "error: write at 0x%lx is not inside %s\n"
#define OUT_OF_WORD_ERROR "error: %zu bytes at 0x%lx overflow the word at %lx\n"

#define CHALLENGE_HIT_INFO "[tracer] challenge hit at 0x%lx\n"
#define UNEXPECTED_TRAP_ERROR "error: unexpected trap at 0x%lx\n"
#define BASE_INFO "[tracer] child pid %d, base address: 0x%lx\n"

typedef struct user_regs_struct user_regs_struct_t;
typedef struct breakpoint breakpoint_t;
typedef int (*operation_t)(pid_t pid, const breakpoint_t *breakpoint);

struct breakpoint {
  uint64_t addr;
  long orig_word;
  operation_t operation;
};

typedef struct challenge {
  uint64_t offset;
  operation_t operation;
} challenge_t;

static breakpoint_t breakpoints[CHALLENGE_COUNT];
static size_t planted_count;
static uint64_t target_base;

int operation_challenge_1(pid_t pid, const breakpoint_t *breakpoint);
int operation_challenge_2(pid_t pid, const breakpoint_t *breakpoint);
int operation_challenge_3(pid_t pid, const breakpoint_t *breakpoint);
int operation_challenge_4(pid_t pid, const breakpoint_t *breakpoint);
int operation_challenge_5(pid_t pid, const breakpoint_t *breakpoint);
int operation_challenge_6(pid_t pid, const breakpoint_t *breakpoint);

/*
 * Where each challenge is decided: the conditional jump that fails it.
 * The trap must sit exactly there. A breakpoint inside a library call is
 * overwritten by what that call returns, which strands the tracee, and a
 * trap only on `jp` lets NaN slip through `jne`.
 */
static const challenge_t CHALLENGES[CHALLENGE_COUNT] = {
    {0x1773, operation_challenge_1},
    {0x17cd, operation_challenge_2},
    {0x1833, operation_challenge_3},
    {0x1915, operation_challenge_4},
    {0x1773, operation_challenge_5},
    {0x1966, operation_challenge_6},
};

/*
 * Reads one word from the target. Success is reported through `word`,
 * failure through the return value, so a word equal to -1 is not an error.
 */
int read_memory(pid_t pid, uint64_t addr, long *word) {
  long peeked;

  errno = 0;
  peeked = ptrace(PTRACE_PEEKTEXT, pid, (void *)addr, NULL);

  if (peeked == -1 && errno != 0) {
    perror(PEEKTEXT_ERROR);
    return EXIT_FAILURE;
  }

  *word = peeked;
  return EXIT_SUCCESS;
}

/*
 * Writes `size` bytes at `addr`, which must fit in a single machine word.
 * The target only accepts whole words, so the bytes around the range are
 * read back and written unchanged.
 */
int write_memory(pid_t pid, uint64_t addr, const void *data, size_t size) {
  uint64_t word_addr = addr - addr % MEMORY_WORD_SIZE;
  size_t byte = addr - word_addr;
  unsigned char bytes[MEMORY_WORD_SIZE];
  long word;
  int result = EXIT_SUCCESS;

  if (addr < target_base) {
    fprintf(stderr, UNMAPPED_ERROR, (unsigned long)addr, TARGET_NAME);
    result = EXIT_FAILURE;
  } else if (byte + size > MEMORY_WORD_SIZE) {
    fprintf(stderr, OUT_OF_WORD_ERROR, size, (unsigned long)addr,
            (unsigned long)word_addr);
    result = EXIT_FAILURE;
  } else {
    result = read_memory(pid, word_addr, &word);
  }

  if (result == EXIT_SUCCESS) {
    memcpy(bytes, &word, MEMORY_WORD_SIZE);
    memcpy(&bytes[byte], data, size);

    if (ptrace(PTRACE_POKETEXT, pid, (void *)word_addr, (void *)word) == -1) {
      perror(POKETEXT_ERROR);
      result = EXIT_FAILURE;
    }
  }

  return result;
}

int read_register(pid_t pid, user_regs_struct_t *registers) {
  if (ptrace(PTRACE_GETREGS, pid, NULL, registers) == -1) {
    perror(GETREGS_ERROR);
    return EXIT_FAILURE;
  }

  return EXIT_SUCCESS;
}

int write_register(pid_t pid, const user_regs_struct_t *registers) {
  if (ptrace(PTRACE_SETREGS, pid, NULL, (void *)registers) == -1) {
    perror(SETREGS_ERROR);
    return EXIT_FAILURE;
  }

  return EXIT_SUCCESS;
}

int operation_challenge_1(pid_t pid, const breakpoint_t *breakpoint) {}

int operation_challenge_2(pid_t pid, const breakpoint_t *breakpoint) {}

int operation_challenge_3(pid_t pid, const breakpoint_t *breakpoint) {}

int operation_challenge_4(pid_t pid, const breakpoint_t *breakpoint) {}

int operation_challenge_5(pid_t pid, const breakpoint_t *breakpoint) {}

uint64_t parse_mapping_start(const char *line) {
  uint64_t start = 0;
  uint64_t end;
  char permissions[PERMISSIONS_LENGTH];

  if (strstr(line, TARGET_NAME) != NULL &&
      sscanf(line, MAPS_FIELDS_FORMAT, &start, &end, permissions) !=
          MAPS_FIELDS_READ) {
    start = 0;
  }

  return start;
}

/*
 * Reads the load base of the target from /proc/<pid>/maps.
 * Success is reported through `base`, failure through the return value,
 * so a valid base of 0 is never mistaken for an error.
 */
int read_base_address(pid_t pid, uint64_t *base) {
  char path[PATH_LENGTH];
  char line[LINE_MAX_LENGTH];
  int written = snprintf(path, sizeof(path), MAPS_PATH_FORMAT, pid);

  if (written < 0 || (size_t)written >= sizeof(path)) {
    fprintf(stderr, MAPS_PATH_ERROR);
    return EXIT_FAILURE;
  }

  FILE *file = fopen(path, FILE_READ_MODE);
  if (file == NULL) {
    perror(FOPEN_MAPS_ERROR);
    return EXIT_FAILURE;
  }

  *base = 0;
  while (*base == 0 && fgets(line, sizeof(line), file) != NULL) {
    *base = parse_mapping_start(line);
  }

  fclose(file);

  if (*base == 0) {
    fprintf(stderr, BASE_NOT_FOUND_ERROR, TARGET_PATH, path);
    return EXIT_FAILURE;
  }

  return EXIT_SUCCESS;
}

/* Saves the original word of the instruction and replaces its first byte. */
int set_breakpoint(pid_t pid, breakpoint_t *breakpoint) {
  long trap;
  int result = read_memory(pid, breakpoint->addr, &breakpoint->orig_word);

  if (result == EXIT_SUCCESS) {
    trap = (breakpoint->orig_word & ~BYTE_MASK) | INT3_OPCODE;

    if (ptrace(PTRACE_POKETEXT, pid, (void *)breakpoint->addr,
               (void *)trap) == -1) {
      perror(POKETEXT_ERROR);
      result = EXIT_FAILURE;
    }
  }

  return result;
}

int clear_breakpoint(pid_t pid, const breakpoint_t *breakpoint) {
  if (ptrace(PTRACE_POKETEXT, pid, (void *)breakpoint->addr,
             (void *)breakpoint->orig_word) == -1) {
    perror(POKETEXT_RESTORE_ERROR);
    return EXIT_FAILURE;
  }

  return EXIT_SUCCESS;
}

int single_step(pid_t pid) {
  if (ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL) == -1) {
    perror(SINGLESTEP_ERROR);
    return EXIT_FAILURE;
  }

  return EXIT_SUCCESS;
}

/* Continues the tracee, delivering `signal` to it unless it is NO_SIGNAL. */
int resume(pid_t pid, int signal) {
  if (ptrace(PTRACE_CONT, pid, NULL, (void *)(long)signal) == -1) {
    perror(CONT_ERROR);
    return EXIT_FAILURE;
  }

  return EXIT_SUCCESS;
}

/* Best effort: the tracee may already be gone, so errors are only reported. */
void detach(pid_t pid) {
  if (ptrace(PTRACE_DETACH, pid, NULL, NULL) == -1 && errno != ESRCH) {
    perror(DETACH_ERROR);
  }

  errno = 0;
}

/* Explains why the tracee is not stopped anymore. Always a failure. */
static int report_termination(int status) {
  if (WIFEXITED(status)) {
    fprintf(stderr, EXITED_ERROR, WEXITSTATUS(status));
  } else if (WIFSIGNALED(status)) {
    fprintf(stderr, SIGNALED_ERROR, WTERMSIG(status));
  } else {
    fprintf(stderr, STALLED_ERROR);
  }

  return EXIT_FAILURE;
}

static int stop_is_trap(int status) {
  return WIFSTOPPED(status) && WSTOPSIG(status) == SIGTRAP;
}

/* Blocks until the tracee reports a state, retrying interrupted waits. */
static int wait_stop(pid_t pid, int *status) {
  int result = EXIT_SUCCESS;

  while (result == EXIT_SUCCESS && waitpid(pid, status, 0) == -1) {
    if (errno != EINTR) {
      perror(WAITPID_ERROR);
      result = EXIT_FAILURE;
    }
    errno = 0;
  }

  return result;
}

/*
 * Runs the tracee until the next SIGTRAP.
 * Every other signal is forwarded untouched, keeping the tracee as
 * undisturbed as possible. Termination is always an error.
 */
int wait_breakpoint(pid_t pid) {
  int status;
  int result = EXIT_SUCCESS;

  if (wait_stop(pid, &status) == EXIT_FAILURE) {
    result = EXIT_FAILURE;
  } else if (stop_is_trap(status)) {
    result = EXIT_SUCCESS;
  } else if (WIFSTOPPED(status)) {
    result = resume(pid, WSTOPSIG(status));
  } else {
    result = report_termination(status);
  }

  return result;
}

/*
 * Only the first hit on a breakpoint is reported. That hit runs the
 * breakpoint operation before the instruction executes, so the condition it
 * evaluates already sees the forged state. The original instruction is then
 * restored, single stepped and the breakpoint planted again; later hits are
 * absorbed by a single step and are not counted as completions.
 */
int handle_breakpoint(pid_t pid, breakpoint_t *breakpoint) {
  int first_hit = breakpoint->orig_word == 0;
  int result = EXIT_SUCCESS;

  if (first_hit) {
    printf(CHALLENGE_HIT_INFO, (unsigned long)breakpoint->addr);
    result = breakpoint->operation(pid, breakpoint);
  }

  if (result == EXIT_SUCCESS && first_hit) {
    result = clear_breakpoint(pid, breakpoint);
  }

  if (result == EXIT_SUCCESS) {
    result = single_step(pid);
  }

  if (result == EXIT_SUCCESS) {
    result = wait_breakpoint(pid);
  }

  if (result == EXIT_SUCCESS && first_hit) {
    result = set_breakpoint(pid, breakpoint);
  }

  return result;
}

/*
 * Maps a trap back to its breakpoint. The cpu reports the trap one byte
 * past the instruction, but a faulting data access can be restarted one
 * byte before it, so both addresses are accepted.
 */
int find_breakpoint(uint64_t addr, size_t planted, breakpoint_t **found) {
  size_t index = 0;

  while (index < planted && breakpoints[index].addr != addr &&
         breakpoints[index].addr != addr + ADDRESS_BACKSTEP) {
    index++;
  }

  if (index == planted) {
    return EXIT_FAILURE;
  }

  *found = &breakpoints[index];

  return EXIT_SUCCESS;
}

/* Handles one trap and lets the tracee continue. */
int process_trap(pid_t pid, uint64_t trap_addr, size_t planted,
                 size_t *handled) {
  breakpoint_t *breakpoint = NULL;
  int result = find_breakpoint(trap_addr, planted, &breakpoint);

  if (result == EXIT_FAILURE) {
    fprintf(stderr, UNEXPECTED_TRAP_ERROR, (unsigned long)trap_addr);
  }

  if (result == EXIT_SUCCESS) {
    if (breakpoint->orig_word == 0) {
      (*handled)++;
    }
    result = handle_breakpoint(pid, breakpoint);
  }

  if (result == EXIT_SUCCESS) {
    result = resume(pid, NO_SIGNAL);
  }

  return result;
}

/* Lets the child finish, so it is never detached mid-execution. */
int wait_for_exit(pid_t pid) {
  int status;
  int result = wait_stop(pid, &status);

  while (result == EXIT_SUCCESS && !WIFEXITED(status) &&
         !WIFSIGNALED(status)) {
    result = wait_stop(pid, &status);
  }

  return result;
}

int wait_for_challenges(pid_t pid, size_t planted) {
  size_t handled = 0;
  int result = EXIT_SUCCESS;

  while (result == EXIT_SUCCESS && handled < planted) {
    user_regs_struct_t registers;

    if (wait_breakpoint(pid) == EXIT_FAILURE) {
      result = EXIT_FAILURE;
    } else if (read_register(pid, &registers) == EXIT_FAILURE) {
      result = EXIT_FAILURE;
    } else {
      result = process_trap(pid, registers.rip - ADDRESS_BACKSTEP, planted,
                            &handled);
    }
  }

  if (result == EXIT_SUCCESS) {
    result = wait_for_exit(pid);
  }

  return result;
}

/* Plants every breakpoint; `planted` counts what actually got installed. */
int plant_breakpoints(pid_t pid, uint64_t base, size_t *planted) {
  size_t index = 0;
  int result = EXIT_SUCCESS;

  *planted = 0;
  while (result == EXIT_SUCCESS && index < CHALLENGE_COUNT) {
    breakpoints[index].addr = base + CHALLENGES[index].offset;
    breakpoints[index].orig_word = 0;
    breakpoints[index].operation = CHALLENGES[index].operation;
    result = set_breakpoint(pid, &breakpoints[index]);
    (*planted)++;
    index++;
  }

  return result;
}

int remove_breakpoints(pid_t pid, size_t planted) {
  size_t restored = 0;
  int result = EXIT_SUCCESS;

  while (result == EXIT_SUCCESS && restored < planted) {
    result = clear_breakpoint(pid, &breakpoints[restored]);
    restored++;
  }

  return result;
}

int tracee_routine(char **args) {
  if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) == -1) {
    perror(TRACEME_ERROR);
    return EXIT_FAILURE;
  }

  if (execv(TARGET_PATH, args) == -1) {
    perror(EXECV_ERROR);
    return EXIT_FAILURE;
  }

  return EXIT_SUCCESS;
}

/* Runs the tracee up to the entry point, when the image is already mapped. */
int wait_for_exec(pid_t pid) {
  int status;

  if (waitpid(pid, &status, 0) == -1) {
    perror(WAITPID_ERROR);
    return EXIT_FAILURE;
  }

  if (resume(pid, NO_SIGNAL) == EXIT_FAILURE ||
      wait_breakpoint(pid) == EXIT_FAILURE) {
    return EXIT_FAILURE;
  }

  return EXIT_SUCCESS;
}

/* Skips every challenge and waits until the tracee finishes on its own. */
int neutralize(pid_t pid, uint64_t base) {
  int result = plant_breakpoints(pid, base, &planted_count);

  if (result == EXIT_SUCCESS) {
    result = resume(pid, NO_SIGNAL);
  }

  if (result == EXIT_SUCCESS) {
    result = wait_for_challenges(pid, planted_count);
  }

  return result;
}

int tracer_routine(pid_t pid) {
  int result;

  if (wait_for_exec(pid) == EXIT_FAILURE) {
    result = EXIT_FAILURE;
  } else if (read_base_address(pid, &target_base) == EXIT_FAILURE) {
    result = EXIT_FAILURE;
  } else {
    printf(BASE_INFO, pid, (unsigned long)target_base);
    result = neutralize(pid, target_base);
  }

  if (result == EXIT_FAILURE) {
    remove_breakpoints(pid, planted_count);
    detach(pid);
  }

  return result;
}

int main(int argc, char **argv) {
  (void)argc; /* the tracee always runs the built-in target */
  pid_t child_pid = fork();

  if (child_pid < 0) {
    perror(FORK_ERROR);
    return EXIT_FAILURE;
  }

  if (child_pid == 0) {
    return tracee_routine(&argv[PROGRAM_INDEX]);
  }

  return tracer_routine(child_pid);
}
