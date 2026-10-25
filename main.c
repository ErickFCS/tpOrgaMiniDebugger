#include <errno.h>
#include <fcntl.h>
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

#define ERROR_OPENING_PID_FILE "fopen /proc/<pid>/maps"

#define PROC_PID_FORMAT "%lx-%lx %7s"

#define TARGET_PATH "./Bomba"
#define PATH_LENGTH 20
#define LINE_MAX_LENGTH 512
#define PERMISIONS_SIZE 8

typedef struct breakPoint {
  uint64_t addr;
  long orig_word;
} breakPoint_t;

typedef struct user_regs_struct user_regs_struct_t;

pid_t child_pid;

uint64_t read_base_address(pid_t pid) {
  char path[PATH_LENGTH];
  snprintf(path, sizeof(path), "/proc/%d/maps", pid);

  FILE *file = fopen(path, "r");
  if (!file) {
    perror(ERROR_OPENING_PID_FILE);
    return 0;
  }

  uint64_t base = 0;
  char line[LINE_MAX_LENGTH];
  while (fgets(line, sizeof(line), file) && !base) {
    if (strstr(line, "Bomba")) {
      uint64_t start, end;
      char perms[PERMISIONS_SIZE];
      if (sscanf(line, PROC_PID_FORMAT, &start, &end, perms) == 3) {
        base = start;
      }
    }
  }

  fclose(file);

  if (!base) {
    fprintf(stderr, "error: could not find %s in /proc/%d/maps\n", TARGET_PATH,
            pid);
  }

  return base;
}

int set_breakpoint(pid_t pid, breakPoint_t breakPoint) {
  long peeked =
      ptrace(PTRACE_PEEKDATA, child_pid, (void *)breakPoint.addr, NULL);

  if (peeked < 0 && errno != EXIT_SUCCESS) {
    perror("PTRACE_PEEKTEXT");

    return EXIT_FAILURE;
  }

  breakPoint.orig_word = peeked;
  long trap = (breakPoint.orig_word & ~0xffL) | 0xccL; /* INT3 */

  if (ptrace(PTRACE_POKETEXT, pid, (void *)breakPoint.addr, (void *)trap) < 0) {
    perror("PTRACE_POKETEXT");

    return EXIT_FAILURE;
  }

  return EXIT_SUCCESS;
}

int clear_breakpoint(pid_t pid, breakPoint_t breakPoint) {
  if (ptrace(PTRACE_POKETEXT, pid, (void *)breakPoint.addr,
             (void *)breakPoint.orig_word) < 0) {
    perror("PTRACE_POKETEXT (restore)");

    return EXIT_FAILURE;
  }

  return EXIT_SUCCESS;
}

int waitBreakPoint(pid_t pid) {
  int hitted = 0;
  int error = 0;
  int status;

  while (!hitted && !error) {
    if (waitpid(child_pid, &status, 0) < 0) {
      perror("waitpid");

      error = 1;

    } else if (WIFEXITED(status)) {
      perror("child exited");

      error = 1;

    } else if (WIFSIGNALED(status)) {
      perror("child stoped with signal");

      error = 1;

    } else if (WIFSTOPPED(status)) {
      int sig = WSTOPSIG(status);

      if (sig != SIGTRAP) {
        if (ptrace(PTRACE_CONT, child_pid, NULL, (void *)(long)sig) < 0) {
          perror("PTRACE_CONT");

          error = 1;
        }

      } else {
        hitted = 1;
      }
    }
  }

  return error;
}

int traceeRoutine(char **args) {
  if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) < 0) {
    perror("PTRACE_TRACEME");
    return EXIT_FAILURE;
  }

  if (execvp(TARGET_PATH, args) < 0) {
    perror("execvp");
    return EXIT_FAILURE;
  }

  return EXIT_SUCCESS;
}

int tracerRoutine(pid_t child_pid) {
  int status;
  if (waitpid(child_pid, &status, 0) < 0) {
    perror("waitpid");

    return EXIT_FAILURE;
  }

  uint64_t base = read_base_address(child_pid);
  if (!base) {
    return EXIT_FAILURE;
  }

  printf("[tracer] child pid %d, base address: 0x%lx\n", child_pid, base);

  breakPoint_t firstChallenge;
  breakPoint_t secondChallenge;
  breakPoint_t thirdChallenge;
  breakPoint_t forthChallenge;
  breakPoint_t fifthChallenge;
  breakPoint_t sixthChallenge;

  firstChallenge.addr = base + 0x176e;
  secondChallenge.addr = base + 0x17c8;
  thirdChallenge.addr = base + 0x182f;
  forthChallenge.addr = base + 0x10;
  fifthChallenge.addr = base + 0x1911;
  sixthChallenge.addr = base + 0x10;

  if (set_breakpoint(child_pid, firstChallenge) < 0) {
    perror("set_breakpoint");

    return EXIT_FAILURE;
  }

  if (set_breakpoint(child_pid, secondChallenge) < 0) {
    perror("set_breakpoint");

    return EXIT_FAILURE;
  }

  if (set_breakpoint(child_pid, thirdChallenge) < 0) {
    perror("set_breakpoint");

    return EXIT_FAILURE;
  }

  if (set_breakpoint(child_pid, forthChallenge) < 0) {
    perror("set_breakpoint");

    return EXIT_FAILURE;
  }

  if (set_breakpoint(child_pid, fifthChallenge) < 0) {
    perror("set_breakpoint");

    return EXIT_FAILURE;
  }

  if (ptrace(PTRACE_CONT, child_pid, NULL, NULL) < 0) {
    perror("PTRACE_CONT");

    return EXIT_FAILURE;
  }

  user_regs_struct_t registers;

  if (waitBreakPoint(child_pid) < 0) {
    perror("wait breakPoint");

    return EXIT_FAILURE;
  }

  if (ptrace(PTRACE_GETREGS, child_pid, NULL, &registers) < 0) {
    perror("PTRACE_GETREGS");

    return EXIT_FAILURE;
  }

  if (ptrace(PTRACE_SETREGS, child_pid, NULL, &registers) < 0) {
    perror("PTRACE_SETREGS");

    return EXIT_FAILURE;
  }

  clear_breakpoint(child_pid, firstChallenge);

  if (ptrace(PTRACE_CONT, child_pid, NULL, NULL) < 0) {
    perror("PTRACE_CONT");

    return EXIT_FAILURE;
  }

  if (waitBreakPoint(child_pid) < 0) {
    perror("wait breakPoint");

    return EXIT_FAILURE;
  }

  if (ptrace(PTRACE_GETREGS, child_pid, NULL, &registers) < 0) {
    perror("PTRACE_GETREGS");

    return EXIT_FAILURE;
  }

  if (ptrace(PTRACE_SETREGS, child_pid, NULL, &registers) < 0) {
    perror("PTRACE_SETREGS");

    return EXIT_FAILURE;
  }

  clear_breakpoint(child_pid, secondChallenge);

  if (ptrace(PTRACE_CONT, child_pid, NULL, NULL) < 0) {
    perror("PTRACE_CONT");

    return EXIT_FAILURE;
  }

  if (waitBreakPoint(child_pid) < 0) {
    perror("wait breakPoint");

    return EXIT_FAILURE;
  }

  if (ptrace(PTRACE_GETREGS, child_pid, NULL, &registers) < 0) {
    perror("PTRACE_GETREGS");

    return EXIT_FAILURE;
  }

  if (ptrace(PTRACE_SETREGS, child_pid, NULL, &registers) < 0) {
    perror("PTRACE_SETREGS");

    return EXIT_FAILURE;
  }

  clear_breakpoint(child_pid, thirdChallenge);

  if (ptrace(PTRACE_CONT, child_pid, NULL, NULL) < 0) {
    perror("PTRACE_CONT");

    return EXIT_FAILURE;
  }

  if (waitBreakPoint(child_pid) < 0) {
    perror("wait breakPoint");

    return EXIT_FAILURE;
  }

  if (ptrace(PTRACE_GETREGS, child_pid, NULL, &registers) < 0) {
    perror("PTRACE_GETREGS");

    return EXIT_FAILURE;
  }

  if (ptrace(PTRACE_SETREGS, child_pid, NULL, &registers) < 0) {
    perror("PTRACE_SETREGS");

    return EXIT_FAILURE;
  }

  clear_breakpoint(child_pid, forthChallenge);

  if (ptrace(PTRACE_CONT, child_pid, NULL, NULL) < 0) {
    perror("PTRACE_CONT");

    return EXIT_FAILURE;
  }

  if (waitBreakPoint(child_pid) < 0) {
    perror("wait breakPoint");

    return EXIT_FAILURE;
  }

  if (ptrace(PTRACE_GETREGS, child_pid, NULL, &registers) < 0) {
    perror("PTRACE_GETREGS");

    return EXIT_FAILURE;
  }

  if (ptrace(PTRACE_SETREGS, child_pid, NULL, &registers) < 0) {
    perror("PTRACE_SETREGS");

    return EXIT_FAILURE;
  }

  clear_breakpoint(child_pid, fifthChallenge);

  if (ptrace(PTRACE_CONT, child_pid, NULL, NULL) < 0) {
    perror("PTRACE_CONT");

    return EXIT_FAILURE;
  }

  if (waitBreakPoint(child_pid) < 0) {
    perror("wait breakPoint");

    return EXIT_FAILURE;
  }

  if (ptrace(PTRACE_GETREGS, child_pid, NULL, &registers) < 0) {
    perror("PTRACE_GETREGS");

    return EXIT_FAILURE;
  }

  if (ptrace(PTRACE_SETREGS, child_pid, NULL, &registers) < 0) {
    perror("PTRACE_SETREGS");

    return EXIT_FAILURE;
  }

  clear_breakpoint(child_pid, sixthChallenge);

  if (ptrace(PTRACE_CONT, child_pid, NULL, NULL) < 0) {
    perror("PTRACE_CONT");

    return EXIT_FAILURE;
  }

  if (waitpid(child_pid, &status, 0) > 0) {
    if (!WIFEXITED(status) && !WIFSIGNALED(status)) {
      if (ptrace(PTRACE_DETACH, child_pid, NULL, NULL) < 0) {
        perror("PTRACE_DETACH");

        return EXIT_FAILURE;
      }
    }
  }

  return EXIT_SUCCESS;
}

int main(int argc, char **argv) {

  child_pid = fork();

  if (child_pid < 0) {
    perror("fork");
    return EXIT_FAILURE;
  }

  if (child_pid == 0) {
    traceeRoutine(argv + 1);
  } else {
    tracerRoutine(child_pid);
  }

  return EXIT_SUCCESS;
}
