#include <stddef.h>
#include <sys/prctl.h>
#include <linux/audit.h>
#include <linux/bpf_common.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include "seccomp-bpf.h"

// __register_filter() performs initialization required for 
// seccomp BPF filter registration. This is where the actual 
// seccomp() syscall is called.
int __register_filter(struct sock_filter *filter, unsigned short syscall_num) {
  // structure sock_fprog is defined in <linux/filter.h>
  // It stores seccomp BPF filter 
  //
  // structure defination:
  // struct sock_fprog { /* Required for SO_ATTACH_FILTER. */
  //    unsigned short      len;  /* Number of filter blocks */
  //    struct sock_filter __user *filter;
  // };
  //
  //
  // seccomp uses sock_fprog in seccomp_perpare_user_filter()
  // It copies sock_fprog from user-space to the kernel-space
  // and calls seccomp_prepare_filter() to prepare seccomp
  // BPF filter to be used.
  //
  // Later, privilege checks and memory allocation is performed
  // and an unattached filter from user sepcified buffer is 
  // created via bpf_prog_create_from_user(). This function 
  // checks BPF instruction length, performs addiotional checks
  // and transformations and finallyy verifies BPF instructions
  // twice by passing it to:
  // 1. classic BPF verifier - bpf_check_classic() 
  // 2. seccomp BPF verifier - seccomp_check_filter()
  //
  // Kernel internally converts BPF (cBPF) instructions to eBPF
  // instruction set that gets executed by eBPF interpreter.
  struct sock_fprog prog = {
    .len = syscall_num,
    .filter = filter
  };

  // prctl() syscall sets no_new_privs attribute of the
  // calling thread to 1, limiting child process/thread
  // to grant any additional privileges.
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == -1) {
    perror("prctl() failed to PR_SET_NO_NEW_PRIVS");
    return 1;
  }

  // Calling seccomp() syscall.
  // seccomp() system call executes the calling process
  // in the seccomp context.
  //
  // glibc does not provide a wrapper for seccomp() so
  // we invoke it indirectly using syscall()
  //
  // It takes three arguments
  // 1. unsigned int op - these are the operations supported
  //    by linux:
  //    a. SECCOMP_SET_MODE_STRICT - allows limited number
  //       of syscalls.
  //    b. SECCOMP_SET_MODE_FILTER - allows user defined
  //       syscalls referenced by a pointer to a BPF filter.
  //       It is passed using uargs.
  //    c. SECCOMP_GET_ACTION_AVAIL - tests if an action is 
  //       is supported by the kernel.
  //    d. SECCOMP_GET_NOTIF_SIZES - gets the size of seccomp
  //       user-space seccomp_notif structure. Can be used 
  //       to allocate memory for sending and receiving
  //       notifications.
  // 2. unsigned int flags - operation flags
  // 3. void __user *uargs - user-space argument passed as a
  //    pointer.
  //
  // Entry point for seccomp() syscall is do_seccomp(), it
  // is responsible for defining, verifying and applying seccomp
  // filter.
  if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog)) {
    perror("seccomp");
    return 1;
  }

  return 0;
}

// Process seccomp cBPF filter 
int __process_filter(struct filter *seccomp_filter) {
  
  // Filter block counter
  int k = 0;
  
  // Syscall counts
  int syscall_cnt = seccomp_filter->count;
  
  // Stores BPF filter block count: 5 + (2 * syscall_cnt)
  // 5: architecture verification instruction blocks
  // 2: BPF filter blocks in the loop
  int block_cnt = 5 + (2 * syscall_cnt);
  
  // sock_filter structure is defined in <linux/filter.h>
  // It is used to define a BPF fllter instruction block  
  // and is exposed as a user API by the kernel.
  //
  //
  // kernel structure defination:
  // struct sock_filter {   /* Filter block */
  //    __u16    code;      /* Actual filter code */
  //    __u8     jt;        /* Jump true */
  //    __u8     jf;        /* Jump false */
  //    __u32    k;         /* Generic multiuse field */
  // };
  //
  // A BPF filter block is an instance of sock_filter, it
  // can be considered as a tuple that contains code i.e.
  // raw BPF instructions, jt and jf jump offsets and k a
  // generic value that BPF instructions will use (can be
  // refered as a constant):
  //
  //
  // Linux socket filter provides us two helper macros
  // that help us initialize sock_struct:
  //
  // 1. BPF_JUMP (code, k, jt, jf)
  // 2. BPF_STMT (code, k)
  //
  // BPF_JUMP macro enables conditional filtering via BPF
  // jump instructions. NOTE: BPF instruction set does not
  // allow backward jumps to avoid loops and kernel crashes.
  //
  // BPF_STMT (i prefer to call it BPF statment) performs
  // operations using instructions on k. Usually used to
  // load or return k. BPF_STMT explicitly set jump offsets
  // to zero.
  struct sock_filter filter[block_cnt];
  
  // seccomp_data structure is defined in <linux/seccomp.h>
  // It stores syscall information that is used by BPF
  // filters as a read-only buffer.
  //
  //
  // kernel structure defination:
  // struct seccomp_data {
  //    int nr;
  //    __u32 arch;
  //    __u64 instruction_pointer;
  //    __u64 args[6];
  // };
  //
  // Members:
  //  nr: syscall number
  //  arch: system architecture to indicate syscall
  //        convention represented as AUDIT_ARCH_*
  //        value defined in <linux/audit.h>
  //  instruction_pointer: memory address stored in EIP at
  //                       syscall time
  //  args[6]: arguments passed to syscall
  //
  // arch ensures correctness since syscall numbers defined 
  // in the kernel varies between system architecture.
  // instruction_pointer allows seccomp to filters syscalls
  // based on the memroy region they were called from.
  //
  // kernel populates seccomp_data structure by calling
  // populate_seccomp_data(). It initializes pt_regs via
  // task_pt_macro(task) macro (task is current task) and
  // uses various helper functions to fetch syscall number,
  // arch, arguments and EIP.
  
  // Loads 32-bit offset of seccomp_data->arch (i.e. system architecture) in k
  filter[k++] = (struct sock_filter) BPF_STMT(BPF_LD + BPF_W + BPF_ABS, offsetof(struct seccomp_data, arch));
  // Jumps one filter block down if system architecture is x86_64 else execute next block
  filter[k++] = (struct sock_filter) BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, AUDIT_ARCH_X86_64, 1, 0);
  // Terminates the process executing filter program 
  filter[k++] = (struct sock_filter) BPF_STMT(BPF_RET + BPF_K, SECCOMP_RET_KILL_PROCESS);
  // Loads system call number in the constant
  filter[k++] = (struct sock_filter) BPF_STMT(BPF_LD + BPF_W + BPF_ABS, offsetof(struct seccomp_data, nr));

  // Checks if the user defined policy is whitelist
  if (seccomp_filter->list == 0) {
    // Define filters for all listed syscalls
    for (int i = 0; i < syscall_cnt; i++) {
      // Execute the next instruction if the syscalls needs to be filtered
      // if notJump one filter block down
      filter[k++] = (struct sock_filter) BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, seccomp_filter->syscall[i], 0, 1);
      // Allow syscall execution and return
      filter[k++] = (struct sock_filter) BPF_STMT(BPF_RET + BPF_K, SECCOMP_RET_ALLOW);
    }
    // Kill the thread and return
    filter[k++] = (struct sock_filter) BPF_STMT(BPF_RET + BPF_K, SECCOMP_RET_KILL);
  }
  // Checks if the user defined policy is blacklist
  else if (seccomp_filter->list == 1) {
    // Define filters for all listed syscalls
    for (int i = 0; i < syscall_cnt; i++) {
      // Execute the next instruction if the syscalls needs to be filtered
      // if not jump one filter block down
      filter[k++] = (struct sock_filter) BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, seccomp_filter->syscall[i], 0, 1);
      // Kills the thread that executed syscall
      filter[k++] = (struct sock_filter) BPF_STMT(BPF_RET + BPF_K, SECCOMP_RET_KILL);
    }
    // Allows syscall execution and return
    filter[k++] = (struct sock_filter) BPF_STMT(BPF_RET + BPF_K, SECCOMP_RET_ALLOW);
  }
  else {
    fprintf(stderr, "Unknown list type.\n");
    return -1;
  }
  
  // Facilitate filter registration by calling __register_filter()
  // Passes constructed filter and count of the filter blocks.
  if (__register_filter(filter, k) == 1) {
    fprintf(stderr, "SECCOMP filter registration failed.\n");
    return -1;
  }

  return 0;
}

int define_filter(struct filter *seccomp_filter) {
  if (__process_filter(seccomp_filter) < 0) {
    fprintf(stderr, "SECCOMP filter processing failed");
  };
  
  return 0;
}
