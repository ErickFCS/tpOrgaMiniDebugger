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
#define TRACEME_ERROR "PTRACE_TRACEME"
#define EXECV_ERROR "execv"
#define WAITPID_ERROR "waitpid"
#define FORK_ERROR "fork"

#define EXITED_ERROR "error: child exited with code %d\n"
#define SIGNALED_ERROR "error: child killed by signal %d\n"
#define STALLED_ERROR "error: child stopped and could not be resumed\n"

#define CHALLENGE_HIT_INFO "[tracer] challenge hit at 0x%lx\n"
#define UNEXPECTED_TRAP_ERROR "error: unexpected trap at 0x%lx\n"
#define BASE_INFO "[tracer] child pid %d, base address: 0x%lx\n"

typedef struct breakpoint {
  uint64_t addr;
  long orig_word;
} breakpoint_t;

typedef struct user_regs_struct user_regs_struct_t;

/*
 * Image-relative addresses where each challenge is decided, taken from the
 * conditional jump that fails it. The trap must sit exactly there: a
 * challenge reads its input through library functions, and a breakpoint
 * inside them is overwritten by the text they return, which strands the
 * tracee.
 */
static const uint64_t CHALLENGE_OFFSETS[CHALLENGE_COUNT] = {
    0x1773, 0x17cd, 0x1833, 0x10, 0x1915, 0x1773,
};

static breakpoint_t breakpoints[CHALLENGE_COUNT];
static size_t planted_count;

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
    uint64_t start;
    uint64_t end;
    char permissions[PERMISSIONS_LENGTH];

    if (strstr(line, TARGET_NAME) != NULL &&
        sscanf(line, MAPS_FIELDS_FORMAT, &start, &end, permissions) ==
            MAPS_FIELDS_READ) {
      *base = start;
    }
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
  errno = 0;
  long peeked = ptrace(PTRACE_PEEKTEXT, pid, (void *)breakpoint->addr, NULL);

  if (peeked == -1 && errno != 0) {
    perror(PEEKTEXT_ERROR);
    return EXIT_FAILURE;
  }

  breakpoint->orig_word = peeked;
  long trap = (peeked & ~BYTE_MASK) | INT3_OPCODE;

  if (ptrace(PTRACE_POKETEXT, pid, (void *)breakpoint->addr, (void *)trap) ==
      -1) {
    perror(POKETEXT_ERROR);
    return EXIT_FAILURE;
  }

  return EXIT_SUCCESS;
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

/* Continues the tracee, delivering `signal` if it is not zero. */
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
 * Only the first hit on a breakpoint is reported. That hit restores the
 * original instruction, single steps over it and plants the breakpoint
 * again. Later hits are absorbed by a single step, so they are not counted
 * as challenge completions.
 */
int handle_breakpoint(pid_t pid, breakpoint_t *breakpoint) {
  int first_hit = breakpoint->orig_word == 0;
  int result = EXIT_SUCCESS;

  if (first_hit) {
    printf(CHALLENGE_HIT_INFO, (unsigned long)breakpoint->addr);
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

int find_breakpoint(uint64_t addr, size_t planted, breakpoint_t **found) {
  size_t index = 0;

  while (index < planted && breakpoints[index].addr != addr) {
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
    result = resume(pid, 0);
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
    } else if (ptrace(PTRACE_GETREGS, pid, NULL, &registers) == -1) {
      perror(GETREGS_ERROR);
      result = EXIT_FAILURE;
    } else {
      result = process_trap(pid, registers.rip - 1, planted, &handled);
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
    breakpoints[index].addr = base + CHALLENGE_OFFSETS[index];
    breakpoints[index].orig_word = 0;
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

  if (resume(pid, 0) == EXIT_FAILURE || wait_breakpoint(pid) == EXIT_FAILURE) {
    return EXIT_FAILURE;
  }

  return EXIT_SUCCESS;
}

/* Skips every challenge and waits until the tracee finishes on its own. */
int neutralize(pid_t pid, uint64_t base) {
  int result = plant_breakpoints(pid, base, &planted_count);

  if (result == EXIT_SUCCESS) {
    result = resume(pid, 0);
  }

  if (result == EXIT_SUCCESS) {
    result = wait_for_challenges(pid, planted_count);
  }

  return result;
}

int tracer_routine(pid_t pid) {
  uint64_t base;
  int result;

  if (wait_for_exec(pid) == EXIT_FAILURE) {
    result = EXIT_FAILURE;
  } else if (read_base_address(pid, &base) == EXIT_FAILURE) {
    result = EXIT_FAILURE;
  } else {
    printf(BASE_INFO, pid, (unsigned long)base);
    result = neutralize(pid, base);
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
