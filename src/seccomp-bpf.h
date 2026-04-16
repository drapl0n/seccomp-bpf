#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <linux/filter.h>

// structure defining filter data
struct filter {
  enum list_type { WL = 0, BL = 1 } list;
  int count;
  int syscall[500];
};

// facilitates filter registration
int __register_filter(struct sock_filter *filter, unsigned short syscall_num);

// processes filters for the specified syscalls
int __process_filter(struct filter *seccomp_filter);

// wrapper function that calls __process_filter
int define_filter(struct filter *seccomp_filter);
