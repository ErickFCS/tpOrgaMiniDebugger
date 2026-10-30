#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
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

#define PATH_LENGTH 32
#define LINE_MAX_LENGTH 512
#define PERMISSIONS_LENGTH 8
#define MAPS_FIELDS_READ 3

#define MEMORY_WORD_SIZE sizeof(long)
#define BYTE_MASK 0xffL
#define INT3_OPCODE 0xccL
#define NO_SIGNAL 0
#define ADDRESS_BACKSTEP 1
#define PROGRAM_INDEX 1
#define CHALLENGE_COUNT 6

#define ZERO_BYTES 0
#define INITIAL_INDEX 0
#define INITIAL_OFFSET 0
#define FIRST_SLOT_INDEX 0
#define RESET_ERRNO 0
#define CHILD_PID 0
#define WAIT_NO_FLAGS 0
#define SYSCALL_ERROR (-1)
#define INITIAL_BASE 0ULL
#define INITIAL_COUNT 0UL
#define INITIAL_ORIG_WORD 0L
#define PTRACE_UNUSED_PARAM 0
#define DIVISION_ROUND_UP_OFFSET 1

#define CHALLENGE_1_OFFSET 0x176eULL
#define CHALLENGE_2_OFFSET 0x17c8ULL
#define CHALLENGE_3_OFFSET 0x182fULL
#define CHALLENGE_4_OFFSET 0x18aeULL
#define CHALLENGE_5_OFFSET 0x1911ULL
#define CHALLENGE_6_OFFSET 0x195fULL

#define STACK_OFFSET_PHASE_1 0x44ULL
#define STACK_OFFSET_PHASE_2 0x48ULL
#define STACK_OFFSET_PHASE_3 0x44ULL
#define STACK_OFFSET_PHASE_5 0x44ULL
#define STACK_OFFSET_PHASE_6 0x4cULL

#define XMM_OFFSET_PHASE_2 12
#define XMM_OFFSET_PHASE_6 16
#define REG_COPY_SIZE_PHASE_4 sizeof(uint32_t)

#define FORK_ERROR "error: failed to fork child process"
#define TRACEME_ERROR "error: ptrace TRACEME failed in child"
#define EXECV_ERROR "error: execv failed to execute target binary"
#define MALLOC_ERROR "error: memory allocation failed for word slots"
#define PEEKTEXT_ERROR "error: ptrace PEEKTEXT failed while reading memory"
#define POKETEXT_ERROR "error: ptrace POKETEXT failed while writing memory"
#define POKETEXT_RESTORE_ERROR "error: ptrace POKETEXT failed while restoring instruction"
#define GETREGS_ERROR "error: ptrace GETREGS failed to read CPU registers"
#define SETREGS_ERROR "error: ptrace SETREGS failed to write CPU registers"
#define GETFPREGS_ERROR "error: ptrace GETFPREGS failed to read floating-point registers"
#define CONT_ERROR "error: ptrace CONT failed to resume target process"
#define DETACH_ERROR "error: ptrace DETACH failed to detach from child process"
#define WAITPID_ERROR "error: waitpid failed while awaiting child state change"
#define FOPEN_MAPS_ERROR "error: failed to open target memory map file"
#define MAPS_PATH_ERROR "error: failed to construct /proc/<pid>/maps path string\n"
#define BASE_NOT_FOUND_ERROR "error: target binary '%s' not found in memory map '%s'\n"
#define EXITED_ERROR "error: child target process terminated unexpectedly with exit code %d\n"
#define SIGNALED_ERROR "error: child target process terminated by fatal signal %d\n"
#define STALLED_ERROR "error: child target process stopped in an unresumable state\n"
#define UNEXPECTED_TRAP_ERROR "error: unexpected trap received at address 0x%lx\n"
#define CHALLENGE_HIT_INFO "[tracer] intercepted challenge breakpoint at 0x%lx\n"
#define BASE_INFO "[tracer] target child pid %d loaded at base address 0x%lx\n"

typedef struct breakpoint breakpoint_t;
typedef struct user_regs_struct user_regs_struct_t;
typedef struct user_fpregs_struct user_fpregs_struct_t;
typedef int (*operation_t)(pid_t pid, const breakpoint_t *breakpoint);

struct breakpoint {
  uint64_t addr;
  long orig_word;
  operation_t operation;
};

typedef struct word_slot {
  uint64_t addr;
  long original;
  size_t offset;
  size_t length;
  size_t data_offset;
} word_slot_t;

typedef struct challenge {
  uint64_t offset;
  operation_t operation;
} challenge_t;

int operation_challenge_1(pid_t pid, const breakpoint_t *breakpoint);
int operation_challenge_2(pid_t pid, const breakpoint_t *breakpoint);
int operation_challenge_3(pid_t pid, const breakpoint_t *breakpoint);
int operation_challenge_4(pid_t pid, const breakpoint_t *breakpoint);
int operation_challenge_5(pid_t pid, const breakpoint_t *breakpoint);
int operation_challenge_6(pid_t pid, const breakpoint_t *breakpoint);

const challenge_t CHALLENGES[CHALLENGE_COUNT] = {
    {CHALLENGE_1_OFFSET, operation_challenge_1},
    {CHALLENGE_2_OFFSET, operation_challenge_2},
    {CHALLENGE_3_OFFSET, operation_challenge_3},
    {CHALLENGE_4_OFFSET, operation_challenge_4},
    {CHALLENGE_5_OFFSET, operation_challenge_5},
    {CHALLENGE_6_OFFSET, operation_challenge_6},
};

static breakpoint_t breakpoints[CHALLENGE_COUNT];
static size_t planted_count;
static uint64_t target_base;

/* Reads a single word from tracee memory */
static int peek_word(pid_t pid, uint64_t addr, long *word) {
  errno = RESET_ERRNO;
  long peeked = ptrace(PTRACE_PEEKTEXT, pid, (void *)addr, NULL);

  if (peeked == SYSCALL_ERROR && errno != RESET_ERRNO) {
    perror(PEEKTEXT_ERROR);
    return EXIT_FAILURE;
  }

  *word = peeked;
  return EXIT_SUCCESS;
}

/* Writes a single word into tracee memory */
static int poke_word(pid_t pid, uint64_t addr, long value) {
  if (ptrace(PTRACE_POKETEXT, pid, (void *)addr, (void *)value) == SYSCALL_ERROR) {
    perror(POKETEXT_ERROR);
    return EXIT_FAILURE;
  }
  return EXIT_SUCCESS;
}

/* Reads a partial word chunk from tracee memory */
static int read_chunk(pid_t pid, uint64_t addr, unsigned char *out,
                      size_t remaining, size_t *bytes_read) {
  uint64_t word_addr = addr - (addr % MEMORY_WORD_SIZE);
  size_t offset = (size_t)(addr - word_addr);
  size_t chunk = MEMORY_WORD_SIZE - offset;
  long word;

  if (chunk > remaining) {
    chunk = remaining;
  }
  if (peek_word(pid, word_addr, &word) != EXIT_SUCCESS) {
    return EXIT_FAILURE;
  }

  memcpy(out, (const unsigned char *)&word + offset, chunk);
  *bytes_read = chunk;
  return EXIT_SUCCESS;
}

/* Reads arbitrary length data from tracee memory */
int read_memory(pid_t pid, uint64_t addr, void *buffer, size_t size) {
  unsigned char *out = buffer;
  size_t done = ZERO_BYTES;
  int result = EXIT_SUCCESS;

  while (done < size && result == EXIT_SUCCESS) {
    size_t chunk = ZERO_BYTES;
    result = read_chunk(pid, addr + done, out + done, size - done, &chunk);
    done += chunk;
  }
  return result;
}

/* Configures addresses and offsets for write slots across words */
static void setup_word_slots(word_slot_t *slots, size_t count,
                             uint64_t first_word, size_t leading, size_t size) {
  size_t done = ZERO_BYTES;

  for (size_t i = INITIAL_INDEX; i < count; i++) {
    slots[i].addr = first_word + (i * MEMORY_WORD_SIZE);
    slots[i].offset = (i == FIRST_SLOT_INDEX) ? leading : INITIAL_OFFSET;
    slots[i].length = MEMORY_WORD_SIZE - slots[i].offset;
    if (slots[i].length > size - done) {
      slots[i].length = size - done;
    }
    slots[i].data_offset = done;
    done += slots[i].length;
  }
}

/* Reads original contents of word slots before writing */
static int read_word_slots(pid_t pid, word_slot_t *slots, size_t count) {
  size_t i = INITIAL_INDEX;
  int result = EXIT_SUCCESS;

  while (i < count && result == EXIT_SUCCESS) {
    result = peek_word(pid, slots[i].addr, &slots[i].original);
    i++;
  }
  return result;
}

/* Rolls back written slots to their original words */
static void rollback_word_slots(pid_t pid, const word_slot_t *slots,
                                size_t count) {
  size_t i = count;

  while (i > INITIAL_INDEX) {
    i--;
    poke_word(pid, slots[i].addr, slots[i].original);
  }
}

/* Writes patched data into memory slots, rolling back on failure */
static int apply_word_slots(pid_t pid, const word_slot_t *slots, size_t count,
                            const unsigned char *in) {
  size_t i = INITIAL_INDEX;
  int result = EXIT_SUCCESS;

  while (i < count && result == EXIT_SUCCESS) {
    unsigned char bytes[MEMORY_WORD_SIZE];
    long patched;

    memcpy(bytes, &slots[i].original, MEMORY_WORD_SIZE);
    memcpy(&bytes[slots[i].offset], in + slots[i].data_offset, slots[i].length);
    memcpy(&patched, bytes, MEMORY_WORD_SIZE);

    if (poke_word(pid, slots[i].addr, patched) != EXIT_SUCCESS) {
      rollback_word_slots(pid, slots, i);
      result = EXIT_FAILURE;
    }
    i++;
  }
  return result;
}

/* Writes arbitrary length data into tracee memory */
int write_memory(pid_t pid, uint64_t addr, const void *data, size_t size) {
  if (size == ZERO_BYTES) {
    return EXIT_SUCCESS;
  }

  uint64_t first_word = addr - (addr % MEMORY_WORD_SIZE);
  size_t leading = (size_t)(addr - first_word);
  size_t count = (leading + size + MEMORY_WORD_SIZE - DIVISION_ROUND_UP_OFFSET) /
                 MEMORY_WORD_SIZE;
  word_slot_t *slots = malloc(count * sizeof(*slots));

  if (slots == NULL) {
    perror(MALLOC_ERROR);
    return EXIT_FAILURE;
  }

  setup_word_slots(slots, count, first_word, leading, size);
  int result = read_word_slots(pid, slots, count);
  if (result == EXIT_SUCCESS) {
    result = apply_word_slots(pid, slots, count, (const unsigned char *)data);
  }

  free(slots);
  return result;
}

/* Reads general-purpose CPU registers from tracee */
int read_register(pid_t pid, user_regs_struct_t *registers) {
  if (ptrace(PTRACE_GETREGS, pid, NULL, registers) == SYSCALL_ERROR) {
    perror(GETREGS_ERROR);
    return EXIT_FAILURE;
  }
  return EXIT_SUCCESS;
}

/* Writes general-purpose CPU registers to tracee */
int write_register(pid_t pid, const user_regs_struct_t *registers) {
  if (ptrace(PTRACE_SETREGS, pid, NULL, (void *)registers) == SYSCALL_ERROR) {
    perror(SETREGS_ERROR);
    return EXIT_FAILURE;
  }
  return EXIT_SUCCESS;
}

/* Reads floating-point registers from tracee */
int read_fp_register(pid_t pid, user_fpregs_struct_t *registers) {
  if (ptrace(PTRACE_GETFPREGS, pid, NULL, registers) == SYSCALL_ERROR) {
    perror(GETFPREGS_ERROR);
    return EXIT_FAILURE;
  }
  return EXIT_SUCCESS;
}

/* Solves challenge 1: injects expected integer from r15 into stack */
int operation_challenge_1(pid_t pid, const breakpoint_t *breakpoint) {
  (void)breakpoint;
  user_regs_struct_t regs;

  if (read_register(pid, &regs) != EXIT_SUCCESS) {
    return EXIT_FAILURE;
  }

  int value = (int)regs.r15;
  return write_memory(pid, regs.rsp + STACK_OFFSET_PHASE_1, &value, sizeof(int));
}

/* Solves challenge 2: injects expected float from xmm into stack */
int operation_challenge_2(pid_t pid, const breakpoint_t *breakpoint) {
  (void)breakpoint;
  user_regs_struct_t regs;
  user_fpregs_struct_t fpregs;

  if (read_register(pid, &regs) != EXIT_SUCCESS ||
      read_fp_register(pid, &fpregs) != EXIT_SUCCESS) {
    return EXIT_FAILURE;
  }

  float value;
  memcpy(&value, &fpregs.xmm_space[XMM_OFFSET_PHASE_2], sizeof(float));
  return write_memory(pid, regs.rsp + STACK_OFFSET_PHASE_2, &value, sizeof(float));
}

/* Solves challenge 3: injects expected integer from rbx into stack */
int operation_challenge_3(pid_t pid, const breakpoint_t *breakpoint) {
  (void)breakpoint;
  user_regs_struct_t regs;

  if (read_register(pid, &regs) != EXIT_SUCCESS) {
    return EXIT_FAILURE;
  }

  int value = (int)regs.rbx;
  return write_memory(pid, regs.rsp + STACK_OFFSET_PHASE_3, &value, sizeof(int));
}

/* Solves challenge 4: copies expected string pointer from rsi to rdi */
int operation_challenge_4(pid_t pid, const breakpoint_t *breakpoint) {
  (void)breakpoint;
  user_regs_struct_t regs;

  if (read_register(pid, &regs) != EXIT_SUCCESS) {
    return EXIT_FAILURE;
  }

  memcpy(&regs.rdi, &regs.rsi, REG_COPY_SIZE_PHASE_4);
  return write_register(pid, &regs);
}

/* Solves challenge 5: injects expected integer from rbx into stack */
int operation_challenge_5(pid_t pid, const breakpoint_t *breakpoint) {
  (void)breakpoint;
  user_regs_struct_t regs;

  if (read_register(pid, &regs) != EXIT_SUCCESS) {
    return EXIT_FAILURE;
  }

  int value = (int)regs.rbx;
  return write_memory(pid, regs.rsp + STACK_OFFSET_PHASE_5, &value, sizeof(int));
}

/* Solves challenge 6: injects expected float from xmm into stack */
int operation_challenge_6(pid_t pid, const breakpoint_t *breakpoint) {
  (void)breakpoint;
  user_regs_struct_t regs;
  user_fpregs_struct_t fpregs;

  if (read_register(pid, &regs) != EXIT_SUCCESS ||
      read_fp_register(pid, &fpregs) != EXIT_SUCCESS) {
    return EXIT_FAILURE;
  }

  float value;
  memcpy(&value, &fpregs.xmm_space[XMM_OFFSET_PHASE_6], sizeof(float));
  return write_memory(pid, regs.rsp + STACK_OFFSET_PHASE_6, &value, sizeof(float));
}

/* Extracts target load address from a single line of maps */
static uint64_t parse_mapping_start(const char *line) {
  uint64_t start = INITIAL_BASE;
  uint64_t end;
  char permissions[PERMISSIONS_LENGTH];

  if (strstr(line, TARGET_NAME) != NULL) {
    if (sscanf(line, MAPS_FIELDS_FORMAT, &start, &end, permissions) !=
        MAPS_FIELDS_READ) {
      start = INITIAL_BASE;
    }
  }
  return start;
}

/* Scans /proc/<pid>/maps file to find target load address */
static uint64_t find_target_base(FILE *file) {
  char line[LINE_MAX_LENGTH];
  uint64_t base = INITIAL_BASE;

  while (base == INITIAL_BASE && fgets(line, sizeof(line), file) != NULL) {
    base = parse_mapping_start(line);
  }
  return base;
}

/* Determines the base address of the target program in tracee memory */
int read_base_address(pid_t pid, uint64_t *base) {
  char path[PATH_LENGTH];
  int written = snprintf(path, sizeof(path), MAPS_PATH_FORMAT, pid);

  if (written < ZERO_BYTES || (size_t)written >= sizeof(path)) {
    fprintf(stderr, MAPS_PATH_ERROR);
    return EXIT_FAILURE;
  }

  FILE *file = fopen(path, FILE_READ_MODE);
  if (file == NULL) {
    perror(FOPEN_MAPS_ERROR);
    return EXIT_FAILURE;
  }

  *base = find_target_base(file);
  fclose(file);

  if (*base == INITIAL_BASE) {
    fprintf(stderr, BASE_NOT_FOUND_ERROR, TARGET_PATH, path);
    return EXIT_FAILURE;
  }
  return EXIT_SUCCESS;
}

/* Injects INT3 trap instruction and saves original word */
int set_breakpoint(pid_t pid, breakpoint_t *breakpoint) {
  if (read_memory(pid, breakpoint->addr, &breakpoint->orig_word,
                  MEMORY_WORD_SIZE) != EXIT_SUCCESS) {
    return EXIT_FAILURE;
  }

  long trap = (breakpoint->orig_word & ~BYTE_MASK) | INT3_OPCODE;
  if (ptrace(PTRACE_POKETEXT, pid, (void *)breakpoint->addr, (void *)trap) ==
      SYSCALL_ERROR) {
    perror(POKETEXT_ERROR);
    return EXIT_FAILURE;
  }
  return EXIT_SUCCESS;
}

/* Restores original instruction word at breakpoint address */
int clear_breakpoint(pid_t pid, const breakpoint_t *breakpoint) {
  if (ptrace(PTRACE_POKETEXT, pid, (void *)breakpoint->addr,
             (void *)breakpoint->orig_word) == SYSCALL_ERROR) {
    perror(POKETEXT_RESTORE_ERROR);
    return EXIT_FAILURE;
  }
  return EXIT_SUCCESS;
}

/* Plants breakpoints for all registered challenges */
int plant_breakpoints(pid_t pid, uint64_t base, size_t *planted) {
  size_t i = INITIAL_INDEX;
  int result = EXIT_SUCCESS;

  *planted = INITIAL_COUNT;
  while (i < CHALLENGE_COUNT && result == EXIT_SUCCESS) {
    breakpoints[i].addr = base + CHALLENGES[i].offset;
    breakpoints[i].orig_word = INITIAL_ORIG_WORD;
    breakpoints[i].operation = CHALLENGES[i].operation;
    result = set_breakpoint(pid, &breakpoints[i]);
    (*planted)++;
    i++;
  }
  return result;
}

/* Restores instructions for all installed breakpoints */
int remove_breakpoints(pid_t pid, size_t planted) {
  size_t restored = INITIAL_COUNT;
  int result = EXIT_SUCCESS;

  while (restored < planted && result == EXIT_SUCCESS) {
    result = clear_breakpoint(pid, &breakpoints[restored]);
    restored++;
  }
  return result;
}

/* Finds installed breakpoint corresponding to trap address */
int find_breakpoint(uint64_t addr, size_t planted, breakpoint_t **found) {
  size_t i = INITIAL_INDEX;

  while (i < planted && breakpoints[i].addr != addr &&
         breakpoints[i].addr != addr + ADDRESS_BACKSTEP) {
    i++;
  }

  if (i == planted) {
    return EXIT_FAILURE;
  }

  *found = &breakpoints[i];
  return EXIT_SUCCESS;
}

/* Rewinds instruction pointer register after trap */
static int rewind_instruction(pid_t pid, uint64_t addr) {
  user_regs_struct_t regs;

  if (read_register(pid, &regs) != EXIT_SUCCESS) {
    return EXIT_FAILURE;
  }

  regs.rip = addr;
  return write_register(pid, &regs);
}

/* Dispatches breakpoint operation, restores instruction, and rewinds rip */
int handle_breakpoint(pid_t pid, breakpoint_t *breakpoint) {
  printf(CHALLENGE_HIT_INFO, (unsigned long)breakpoint->addr);

  if (breakpoint->operation(pid, breakpoint) != EXIT_SUCCESS) {
    return EXIT_FAILURE;
  }
  if (clear_breakpoint(pid, breakpoint) != EXIT_SUCCESS) {
    return EXIT_FAILURE;
  }
  return rewind_instruction(pid, breakpoint->addr);
}

/* Resumes tracee execution, delivering signal if non-zero */
int resume(pid_t pid, int signal) {
  if (ptrace(PTRACE_CONT, pid, NULL, (void *)(long)signal) == SYSCALL_ERROR) {
    perror(CONT_ERROR);
    return EXIT_FAILURE;
  }
  return EXIT_SUCCESS;
}

/* Detaches from tracee child process */
void detach(pid_t pid) {
  if (ptrace(PTRACE_DETACH, pid, NULL, NULL) == SYSCALL_ERROR && errno != ESRCH) {
    perror(DETACH_ERROR);
  }
  errno = RESET_ERRNO;
}

/* Formats and prints tracee termination error */
int report_termination(int status) {
  if (WIFEXITED(status)) {
    fprintf(stderr, EXITED_ERROR, WEXITSTATUS(status));
  } else if (WIFSIGNALED(status)) {
    fprintf(stderr, SIGNALED_ERROR, WTERMSIG(status));
  } else {
    fprintf(stderr, STALLED_ERROR);
  }
  return EXIT_FAILURE;
}

/* Returns non-zero if tracee stopped due to SIGTRAP */
int stop_is_trap(int status) {
  return WIFSTOPPED(status) && WSTOPSIG(status) == SIGTRAP;
}

/* Waits for child process state change, handling EINTR */
int wait_stop(pid_t pid, int *status) {
  int result = EXIT_SUCCESS;

  while (result == EXIT_SUCCESS &&
         waitpid(pid, status, WAIT_NO_FLAGS) == SYSCALL_ERROR) {
    if (errno != EINTR) {
      perror(WAITPID_ERROR);
      result = EXIT_FAILURE;
    }
    errno = RESET_ERRNO;
  }
  return result;
}

/* Waits until tracee reaches next SIGTRAP, forwarding signals */
int wait_breakpoint(pid_t pid) {
  int status;
  int result = EXIT_SUCCESS;
  bool found = false;

  while (!found && result != EXIT_FAILURE) {
    if (wait_stop(pid, &status) != EXIT_SUCCESS) {
      result = EXIT_FAILURE;
    } else if (stop_is_trap(status)) {
      found = true;
    } else if (WIFSTOPPED(status)) {
      result = resume(pid, WSTOPSIG(status));
    } else {
      result = report_termination(status);
    }
  }
  return result;
}

/* Processes trap event by running solver and continuing tracee */
int process_trap(pid_t pid, uint64_t trap_addr, size_t planted,
                 size_t *handled) {
  breakpoint_t *breakpoint = NULL;

  if (find_breakpoint(trap_addr, planted, &breakpoint) != EXIT_SUCCESS) {
    fprintf(stderr, UNEXPECTED_TRAP_ERROR, (unsigned long)trap_addr);
    return EXIT_FAILURE;
  }

  (*handled)++;
  if (handle_breakpoint(pid, breakpoint) != EXIT_SUCCESS) {
    return EXIT_FAILURE;
  }
  return resume(pid, NO_SIGNAL);
}

/* Waits until tracee finishes execution cleanly */
int wait_for_exit(pid_t pid) {
  int status;
  int result = wait_stop(pid, &status);

  while (result == EXIT_SUCCESS && !WIFEXITED(status) && !WIFSIGNALED(status)) {
    if (WIFSTOPPED(status)) {
      result = resume(pid, NO_SIGNAL);
    }
    if (result == EXIT_SUCCESS) {
      result = wait_stop(pid, &status);
    }
  }
  return result;
}

/* Intercepts each challenge breakpoint until all are resolved */
int wait_for_challenges(pid_t pid, size_t planted) {
  size_t handled = INITIAL_COUNT;
  int result = EXIT_SUCCESS;

  while (result == EXIT_SUCCESS && handled < planted) {
    user_regs_struct_t registers;

    if (wait_breakpoint(pid) != EXIT_SUCCESS) {
      result = EXIT_FAILURE;
    } else if (read_register(pid, &registers) != EXIT_SUCCESS) {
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

/* Prepares child process to be traced and executes target binary */
int tracee_routine(char **args) {
  if (ptrace(PTRACE_TRACEME, PTRACE_UNUSED_PARAM, NULL, NULL) == SYSCALL_ERROR) {
    perror(TRACEME_ERROR);
    return EXIT_FAILURE;
  }
  if (execv(TARGET_PATH, args) == SYSCALL_ERROR) {
    perror(EXECV_ERROR);
    return EXIT_FAILURE;
  }
  return EXIT_SUCCESS;
}

/* Waits for child execv to complete and stop at entry */
int wait_for_exec(pid_t pid) {
  int status;

  if (waitpid(pid, &status, WAIT_NO_FLAGS) == SYSCALL_ERROR) {
    perror(WAITPID_ERROR);
    return EXIT_FAILURE;
  }
  if (!stop_is_trap(status)) {
    return report_termination(status);
  }
  return EXIT_SUCCESS;
}

/* Plants breakpoints and supervises challenge execution */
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

/* Main tracer supervisory loop */
int tracer_routine(pid_t pid) {
  int result = wait_for_exec(pid);

  if (result == EXIT_SUCCESS) {
    result = read_base_address(pid, &target_base);
  }
  if (result == EXIT_SUCCESS) {
    printf(BASE_INFO, pid, (unsigned long)target_base);
    result = neutralize(pid, target_base);
  }

  if (result == EXIT_FAILURE) {
    remove_breakpoints(pid, planted_count);
    detach(pid);
  }
  return result;
}

/* Program entry point: forks child and launches tracer */
int main(int argc, char **argv) {
  (void)argc;
  pid_t child_pid = fork();

  if (child_pid == SYSCALL_ERROR) {
    perror(FORK_ERROR);
    return EXIT_FAILURE;
  }

  if (child_pid == CHILD_PID) {
    return tracee_routine(&argv[PROGRAM_INDEX]);
  }

  return tracer_routine(child_pid);
}
