#include "seccomp-bpf.h"

int main(int argc, char *argv[]) {
  // struct filter defines seccomp policy
  struct filter my_filter = {
    .list = BL,   // list type
    .count = 4,   // syscall count
    .syscall = {  // syscall names
                SYS_mkdir,  SYS_rmdir, SYS_chown, SYS_chmod}};

  // define seccomp filter
  if (define_filter(&my_filter) < 0) {
    fprintf(stderr, "SECCOMP filter defination failed.\n");
  }

  if (argc < 2) {
    fprintf(stderr, "Usage: ./jail <program name>\n");
    exit(EXIT_FAILURE);
  }

  // seccomp policy will be applied to the
  // executed process
  execve(argv[1], &argv[1], NULL);
  perror("execv");
  exit(EXIT_FAILURE);
}
