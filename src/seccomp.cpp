#include "seccomp.hpp"
#include "seccomp_internal.hpp"

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <limits>
#include <nlohmann/json.hpp>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#if defined(__linux__)
#include <asm/unistd.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

#ifndef BPF_LD
#define BPF_LD 0x00
#endif
#ifndef BPF_ALU
#define BPF_ALU 0x04
#endif
#ifndef BPF_JMP
#define BPF_JMP 0x05
#endif
#ifndef BPF_RET
#define BPF_RET 0x06
#endif
#ifndef BPF_W
#define BPF_W 0x00
#endif
#ifndef BPF_ABS
#define BPF_ABS 0x20
#endif
#ifndef BPF_AND
#define BPF_AND 0x50
#endif
#ifndef BPF_JA
#define BPF_JA 0x00
#endif
#ifndef BPF_JEQ
#define BPF_JEQ 0x10
#endif
#ifndef BPF_JGT
#define BPF_JGT 0x20
#endif
#ifndef BPF_JGE
#define BPF_JGE 0x30
#endif
#ifndef BPF_K
#define BPF_K 0x00
#endif
#ifndef BPF_MAXINSNS
#define BPF_MAXINSNS 4096
#endif

#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif
#ifndef SECCOMP_RET_KILL_THREAD
#define SECCOMP_RET_KILL_THREAD 0x00000000U
#endif
#ifndef SECCOMP_RET_TRAP
#define SECCOMP_RET_TRAP 0x00030000U
#endif
#ifndef SECCOMP_RET_ERRNO
#define SECCOMP_RET_ERRNO 0x00050000U
#endif
#ifndef SECCOMP_RET_TRACE
#define SECCOMP_RET_TRACE 0x7ff00000U
#endif
#ifndef SECCOMP_RET_LOG
#define SECCOMP_RET_LOG 0x7ffc0000U
#endif
#ifndef SECCOMP_RET_ALLOW
#define SECCOMP_RET_ALLOW 0x7fff0000U
#endif
#ifndef SECCOMP_RET_DATA
#define SECCOMP_RET_DATA 0x0000ffffU
#endif
#ifndef SECCOMP_SET_MODE_FILTER
#define SECCOMP_SET_MODE_FILTER 1UL
#endif
#ifndef SECCOMP_MODE_FILTER
#define SECCOMP_MODE_FILTER 2UL
#endif
#ifndef PR_SET_SECCOMP
#define PR_SET_SECCOMP 22
#endif

#ifndef AUDIT_ARCH_X86_64
#define AUDIT_ARCH_X86_64 0xC000003EU
#endif
#ifndef AUDIT_ARCH_AARCH64
#define AUDIT_ARCH_AARCH64 0xC00000B7U
#endif
#ifndef AUDIT_ARCH_RISCV64
#define AUDIT_ARCH_RISCV64 0xC00000F3U
#endif
#ifndef AUDIT_ARCH_I386
#define AUDIT_ARCH_I386 0x40000003U
#endif
#ifndef AUDIT_ARCH_ARM
#define AUDIT_ARCH_ARM 0x40000028U
#endif

namespace catbox {

namespace {

constexpr std::uint32_t kOffsetNr = 0U;
constexpr std::uint32_t kOffsetArch = 4U;
constexpr std::uint32_t kOffsetArgs = 16U;
constexpr std::uint32_t kX32SyscallBit = 0x40000000U;
constexpr std::uint32_t kMaxErrnoRet = 4095U;
constexpr std::uint32_t kDefaultErrnoEperm = 1U;

struct SyscallEntry {
    std::string_view name;
    int nr;
};

constexpr SyscallEntry kSyscallTable[] = {
#ifdef __NR_read
    {"read", __NR_read},
#endif
#ifdef __NR_write
    {"write", __NR_write},
#endif
#ifdef __NR_open
    {"open", __NR_open},
#endif
#ifdef __NR_openat
    {"openat", __NR_openat},
#endif
#ifdef __NR_openat2
    {"openat2", __NR_openat2},
#endif
#ifdef __NR_close
    {"close", __NR_close},
#endif
#ifdef __NR_close_range
    {"close_range", __NR_close_range},
#endif
#ifdef __NR_stat
    {"stat", __NR_stat},
#endif
#ifdef __NR_fstat
    {"fstat", __NR_fstat},
#endif
#ifdef __NR_lstat
    {"lstat", __NR_lstat},
#endif
#ifdef __NR_newfstatat
    {"newfstatat", __NR_newfstatat},
#endif
#ifdef __NR_statx
    {"statx", __NR_statx},
#endif
#ifdef __NR_poll
    {"poll", __NR_poll},
#endif
#ifdef __NR_ppoll
    {"ppoll", __NR_ppoll},
#endif
#ifdef __NR_lseek
    {"lseek", __NR_lseek},
#endif
#ifdef __NR_mmap
    {"mmap", __NR_mmap},
#endif
#ifdef __NR_mprotect
    {"mprotect", __NR_mprotect},
#endif
#ifdef __NR_munmap
    {"munmap", __NR_munmap},
#endif
#ifdef __NR_brk
    {"brk", __NR_brk},
#endif
#ifdef __NR_rt_sigaction
    {"rt_sigaction", __NR_rt_sigaction},
#endif
#ifdef __NR_rt_sigprocmask
    {"rt_sigprocmask", __NR_rt_sigprocmask},
#endif
#ifdef __NR_rt_sigreturn
    {"rt_sigreturn", __NR_rt_sigreturn},
#endif
#ifdef __NR_rt_sigsuspend
    {"rt_sigsuspend", __NR_rt_sigsuspend},
#endif
#ifdef __NR_sigreturn
    {"sigreturn", __NR_sigreturn},
#endif
#ifdef __NR_ioctl
    {"ioctl", __NR_ioctl},
#endif
#ifdef __NR_pread64
    {"pread64", __NR_pread64},
#endif
#ifdef __NR_pwrite64
    {"pwrite64", __NR_pwrite64},
#endif
#ifdef __NR_readv
    {"readv", __NR_readv},
#endif
#ifdef __NR_writev
    {"writev", __NR_writev},
#endif
#ifdef __NR_preadv
    {"preadv", __NR_preadv},
#endif
#ifdef __NR_pwritev
    {"pwritev", __NR_pwritev},
#endif
#ifdef __NR_preadv2
    {"preadv2", __NR_preadv2},
#endif
#ifdef __NR_pwritev2
    {"pwritev2", __NR_pwritev2},
#endif
#ifdef __NR_access
    {"access", __NR_access},
#endif
#ifdef __NR_faccessat
    {"faccessat", __NR_faccessat},
#endif
#ifdef __NR_faccessat2
    {"faccessat2", __NR_faccessat2},
#endif
#ifdef __NR_pipe
    {"pipe", __NR_pipe},
#endif
#ifdef __NR_pipe2
    {"pipe2", __NR_pipe2},
#endif
#ifdef __NR_select
    {"select", __NR_select},
#endif
#ifdef __NR_pselect6
    {"pselect6", __NR_pselect6},
#endif
#ifdef __NR_sched_yield
    {"sched_yield", __NR_sched_yield},
#endif
#ifdef __NR_mremap
    {"mremap", __NR_mremap},
#endif
#ifdef __NR_msync
    {"msync", __NR_msync},
#endif
#ifdef __NR_mincore
    {"mincore", __NR_mincore},
#endif
#ifdef __NR_madvise
    {"madvise", __NR_madvise},
#endif
#ifdef __NR_shmget
    {"shmget", __NR_shmget},
#endif
#ifdef __NR_shmat
    {"shmat", __NR_shmat},
#endif
#ifdef __NR_shmctl
    {"shmctl", __NR_shmctl},
#endif
#ifdef __NR_shmdt
    {"shmdt", __NR_shmdt},
#endif
#ifdef __NR_dup
    {"dup", __NR_dup},
#endif
#ifdef __NR_dup2
    {"dup2", __NR_dup2},
#endif
#ifdef __NR_dup3
    {"dup3", __NR_dup3},
#endif
#ifdef __NR_pause
    {"pause", __NR_pause},
#endif
#ifdef __NR_nanosleep
    {"nanosleep", __NR_nanosleep},
#endif
#ifdef __NR_clock_nanosleep
    {"clock_nanosleep", __NR_clock_nanosleep},
#endif
#ifdef __NR_getitimer
    {"getitimer", __NR_getitimer},
#endif
#ifdef __NR_alarm
    {"alarm", __NR_alarm},
#endif
#ifdef __NR_setitimer
    {"setitimer", __NR_setitimer},
#endif
#ifdef __NR_getpid
    {"getpid", __NR_getpid},
#endif
#ifdef __NR_sendfile
    {"sendfile", __NR_sendfile},
#endif
#ifdef __NR_socket
    {"socket", __NR_socket},
#endif
#ifdef __NR_connect
    {"connect", __NR_connect},
#endif
#ifdef __NR_accept
    {"accept", __NR_accept},
#endif
#ifdef __NR_accept4
    {"accept4", __NR_accept4},
#endif
#ifdef __NR_sendto
    {"sendto", __NR_sendto},
#endif
#ifdef __NR_recvfrom
    {"recvfrom", __NR_recvfrom},
#endif
#ifdef __NR_sendmsg
    {"sendmsg", __NR_sendmsg},
#endif
#ifdef __NR_recvmsg
    {"recvmsg", __NR_recvmsg},
#endif
#ifdef __NR_sendmmsg
    {"sendmmsg", __NR_sendmmsg},
#endif
#ifdef __NR_recvmmsg
    {"recvmmsg", __NR_recvmmsg},
#endif
#ifdef __NR_shutdown
    {"shutdown", __NR_shutdown},
#endif
#ifdef __NR_bind
    {"bind", __NR_bind},
#endif
#ifdef __NR_listen
    {"listen", __NR_listen},
#endif
#ifdef __NR_getsockname
    {"getsockname", __NR_getsockname},
#endif
#ifdef __NR_getpeername
    {"getpeername", __NR_getpeername},
#endif
#ifdef __NR_socketpair
    {"socketpair", __NR_socketpair},
#endif
#ifdef __NR_setsockopt
    {"setsockopt", __NR_setsockopt},
#endif
#ifdef __NR_getsockopt
    {"getsockopt", __NR_getsockopt},
#endif
#ifdef __NR_clone
    {"clone", __NR_clone},
#endif
#ifdef __NR_clone3
    {"clone3", __NR_clone3},
#endif
#ifdef __NR_fork
    {"fork", __NR_fork},
#endif
#ifdef __NR_vfork
    {"vfork", __NR_vfork},
#endif
#ifdef __NR_execve
    {"execve", __NR_execve},
#endif
#ifdef __NR_execveat
    {"execveat", __NR_execveat},
#endif
#ifdef __NR_exit
    {"exit", __NR_exit},
#endif
#ifdef __NR_exit_group
    {"exit_group", __NR_exit_group},
#endif
#ifdef __NR_wait4
    {"wait4", __NR_wait4},
#endif
#ifdef __NR_waitpid
    {"waitpid", __NR_waitpid},
#endif
#ifdef __NR_waitid
    {"waitid", __NR_waitid},
#endif
#ifdef __NR_kill
    {"kill", __NR_kill},
#endif
#ifdef __NR_tgkill
    {"tgkill", __NR_tgkill},
#endif
#ifdef __NR_tkill
    {"tkill", __NR_tkill},
#endif
#ifdef __NR_uname
    {"uname", __NR_uname},
#endif
#ifdef __NR_semget
    {"semget", __NR_semget},
#endif
#ifdef __NR_semop
    {"semop", __NR_semop},
#endif
#ifdef __NR_semtimedop
    {"semtimedop", __NR_semtimedop},
#endif
#ifdef __NR_semctl
    {"semctl", __NR_semctl},
#endif
#ifdef __NR_msgget
    {"msgget", __NR_msgget},
#endif
#ifdef __NR_msgsnd
    {"msgsnd", __NR_msgsnd},
#endif
#ifdef __NR_msgrcv
    {"msgrcv", __NR_msgrcv},
#endif
#ifdef __NR_msgctl
    {"msgctl", __NR_msgctl},
#endif
#ifdef __NR_fcntl
    {"fcntl", __NR_fcntl},
#endif
#ifdef __NR_flock
    {"flock", __NR_flock},
#endif
#ifdef __NR_fsync
    {"fsync", __NR_fsync},
#endif
#ifdef __NR_fdatasync
    {"fdatasync", __NR_fdatasync},
#endif
#ifdef __NR_truncate
    {"truncate", __NR_truncate},
#endif
#ifdef __NR_ftruncate
    {"ftruncate", __NR_ftruncate},
#endif
#ifdef __NR_getdents
    {"getdents", __NR_getdents},
#endif
#ifdef __NR_getdents64
    {"getdents64", __NR_getdents64},
#endif
#ifdef __NR_getcwd
    {"getcwd", __NR_getcwd},
#endif
#ifdef __NR_chdir
    {"chdir", __NR_chdir},
#endif
#ifdef __NR_fchdir
    {"fchdir", __NR_fchdir},
#endif
#ifdef __NR_rename
    {"rename", __NR_rename},
#endif
#ifdef __NR_renameat
    {"renameat", __NR_renameat},
#endif
#ifdef __NR_renameat2
    {"renameat2", __NR_renameat2},
#endif
#ifdef __NR_mkdir
    {"mkdir", __NR_mkdir},
#endif
#ifdef __NR_mkdirat
    {"mkdirat", __NR_mkdirat},
#endif
#ifdef __NR_rmdir
    {"rmdir", __NR_rmdir},
#endif
#ifdef __NR_creat
    {"creat", __NR_creat},
#endif
#ifdef __NR_link
    {"link", __NR_link},
#endif
#ifdef __NR_linkat
    {"linkat", __NR_linkat},
#endif
#ifdef __NR_unlink
    {"unlink", __NR_unlink},
#endif
#ifdef __NR_unlinkat
    {"unlinkat", __NR_unlinkat},
#endif
#ifdef __NR_symlink
    {"symlink", __NR_symlink},
#endif
#ifdef __NR_symlinkat
    {"symlinkat", __NR_symlinkat},
#endif
#ifdef __NR_readlink
    {"readlink", __NR_readlink},
#endif
#ifdef __NR_readlinkat
    {"readlinkat", __NR_readlinkat},
#endif
#ifdef __NR_chmod
    {"chmod", __NR_chmod},
#endif
#ifdef __NR_fchmod
    {"fchmod", __NR_fchmod},
#endif
#ifdef __NR_fchmodat
    {"fchmodat", __NR_fchmodat},
#endif
#ifdef __NR_fchmodat2
    {"fchmodat2", __NR_fchmodat2},
#endif
#ifdef __NR_chown
    {"chown", __NR_chown},
#endif
#ifdef __NR_fchown
    {"fchown", __NR_fchown},
#endif
#ifdef __NR_lchown
    {"lchown", __NR_lchown},
#endif
#ifdef __NR_fchownat
    {"fchownat", __NR_fchownat},
#endif
#ifdef __NR_umask
    {"umask", __NR_umask},
#endif
#ifdef __NR_gettimeofday
    {"gettimeofday", __NR_gettimeofday},
#endif
#ifdef __NR_settimeofday
    {"settimeofday", __NR_settimeofday},
#endif
#ifdef __NR_getrlimit
    {"getrlimit", __NR_getrlimit},
#endif
#ifdef __NR_setrlimit
    {"setrlimit", __NR_setrlimit},
#endif
#ifdef __NR_prlimit64
    {"prlimit64", __NR_prlimit64},
#endif
#ifdef __NR_getrusage
    {"getrusage", __NR_getrusage},
#endif
#ifdef __NR_sysinfo
    {"sysinfo", __NR_sysinfo},
#endif
#ifdef __NR_times
    {"times", __NR_times},
#endif
#ifdef __NR_ptrace
    {"ptrace", __NR_ptrace},
#endif
#ifdef __NR_getuid
    {"getuid", __NR_getuid},
#endif
#ifdef __NR_syslog
    {"syslog", __NR_syslog},
#endif
#ifdef __NR_getgid
    {"getgid", __NR_getgid},
#endif
#ifdef __NR_setuid
    {"setuid", __NR_setuid},
#endif
#ifdef __NR_setgid
    {"setgid", __NR_setgid},
#endif
#ifdef __NR_geteuid
    {"geteuid", __NR_geteuid},
#endif
#ifdef __NR_getegid
    {"getegid", __NR_getegid},
#endif
#ifdef __NR_setpgid
    {"setpgid", __NR_setpgid},
#endif
#ifdef __NR_getppid
    {"getppid", __NR_getppid},
#endif
#ifdef __NR_getpgrp
    {"getpgrp", __NR_getpgrp},
#endif
#ifdef __NR_setsid
    {"setsid", __NR_setsid},
#endif
#ifdef __NR_setreuid
    {"setreuid", __NR_setreuid},
#endif
#ifdef __NR_setregid
    {"setregid", __NR_setregid},
#endif
#ifdef __NR_getgroups
    {"getgroups", __NR_getgroups},
#endif
#ifdef __NR_setgroups
    {"setgroups", __NR_setgroups},
#endif
#ifdef __NR_setresuid
    {"setresuid", __NR_setresuid},
#endif
#ifdef __NR_getresuid
    {"getresuid", __NR_getresuid},
#endif
#ifdef __NR_setresgid
    {"setresgid", __NR_setresgid},
#endif
#ifdef __NR_getresgid
    {"getresgid", __NR_getresgid},
#endif
#ifdef __NR_getpgid
    {"getpgid", __NR_getpgid},
#endif
#ifdef __NR_setfsuid
    {"setfsuid", __NR_setfsuid},
#endif
#ifdef __NR_setfsgid
    {"setfsgid", __NR_setfsgid},
#endif
#ifdef __NR_getsid
    {"getsid", __NR_getsid},
#endif
#ifdef __NR_capget
    {"capget", __NR_capget},
#endif
#ifdef __NR_capset
    {"capset", __NR_capset},
#endif
#ifdef __NR_rt_sigpending
    {"rt_sigpending", __NR_rt_sigpending},
#endif
#ifdef __NR_rt_sigtimedwait
    {"rt_sigtimedwait", __NR_rt_sigtimedwait},
#endif
#ifdef __NR_rt_sigqueueinfo
    {"rt_sigqueueinfo", __NR_rt_sigqueueinfo},
#endif
#ifdef __NR_rt_tgsigqueueinfo
    {"rt_tgsigqueueinfo", __NR_rt_tgsigqueueinfo},
#endif
#ifdef __NR_sigaltstack
    {"sigaltstack", __NR_sigaltstack},
#endif
#ifdef __NR_utime
    {"utime", __NR_utime},
#endif
#ifdef __NR_utimes
    {"utimes", __NR_utimes},
#endif
#ifdef __NR_utimensat
    {"utimensat", __NR_utimensat},
#endif
#ifdef __NR_futimesat
    {"futimesat", __NR_futimesat},
#endif
#ifdef __NR_mknod
    {"mknod", __NR_mknod},
#endif
#ifdef __NR_mknodat
    {"mknodat", __NR_mknodat},
#endif
#ifdef __NR_uselib
    {"uselib", __NR_uselib},
#endif
#ifdef __NR_personality
    {"personality", __NR_personality},
#endif
#ifdef __NR_ustat
    {"ustat", __NR_ustat},
#endif
#ifdef __NR_statfs
    {"statfs", __NR_statfs},
#endif
#ifdef __NR_fstatfs
    {"fstatfs", __NR_fstatfs},
#endif
#ifdef __NR_sysfs
    {"sysfs", __NR_sysfs},
#endif
#ifdef __NR_getpriority
    {"getpriority", __NR_getpriority},
#endif
#ifdef __NR_setpriority
    {"setpriority", __NR_setpriority},
#endif
#ifdef __NR_sched_setparam
    {"sched_setparam", __NR_sched_setparam},
#endif
#ifdef __NR_sched_getparam
    {"sched_getparam", __NR_sched_getparam},
#endif
#ifdef __NR_sched_setscheduler
    {"sched_setscheduler", __NR_sched_setscheduler},
#endif
#ifdef __NR_sched_getscheduler
    {"sched_getscheduler", __NR_sched_getscheduler},
#endif
#ifdef __NR_sched_get_priority_max
    {"sched_get_priority_max", __NR_sched_get_priority_max},
#endif
#ifdef __NR_sched_get_priority_min
    {"sched_get_priority_min", __NR_sched_get_priority_min},
#endif
#ifdef __NR_sched_rr_get_interval
    {"sched_rr_get_interval", __NR_sched_rr_get_interval},
#endif
#ifdef __NR_mlock
    {"mlock", __NR_mlock},
#endif
#ifdef __NR_munlock
    {"munlock", __NR_munlock},
#endif
#ifdef __NR_mlockall
    {"mlockall", __NR_mlockall},
#endif
#ifdef __NR_munlockall
    {"munlockall", __NR_munlockall},
#endif
#ifdef __NR_mlock2
    {"mlock2", __NR_mlock2},
#endif
#ifdef __NR_vhangup
    {"vhangup", __NR_vhangup},
#endif
#ifdef __NR_modify_ldt
    {"modify_ldt", __NR_modify_ldt},
#endif
#ifdef __NR_pivot_root
    {"pivot_root", __NR_pivot_root},
#endif
#ifdef __NR__sysctl
    {"_sysctl", __NR__sysctl},
#endif
#ifdef __NR_prctl
    {"prctl", __NR_prctl},
#endif
#ifdef __NR_arch_prctl
    {"arch_prctl", __NR_arch_prctl},
#endif
#ifdef __NR_adjtimex
    {"adjtimex", __NR_adjtimex},
#endif
#ifdef __NR_clock_adjtime
    {"clock_adjtime", __NR_clock_adjtime},
#endif
#ifdef __NR_chroot
    {"chroot", __NR_chroot},
#endif
#ifdef __NR_sync
    {"sync", __NR_sync},
#endif
#ifdef __NR_syncfs
    {"syncfs", __NR_syncfs},
#endif
#ifdef __NR_acct
    {"acct", __NR_acct},
#endif
#ifdef __NR_mount
    {"mount", __NR_mount},
#endif
#ifdef __NR_umount
    {"umount", __NR_umount},
#endif
#ifdef __NR_umount2
    {"umount2", __NR_umount2},
#endif
#ifdef __NR_swapon
    {"swapon", __NR_swapon},
#endif
#ifdef __NR_swapoff
    {"swapoff", __NR_swapoff},
#endif
#ifdef __NR_reboot
    {"reboot", __NR_reboot},
#endif
#ifdef __NR_sethostname
    {"sethostname", __NR_sethostname},
#endif
#ifdef __NR_setdomainname
    {"setdomainname", __NR_setdomainname},
#endif
#ifdef __NR_iopl
    {"iopl", __NR_iopl},
#endif
#ifdef __NR_ioperm
    {"ioperm", __NR_ioperm},
#endif
#ifdef __NR_create_module
    {"create_module", __NR_create_module},
#endif
#ifdef __NR_init_module
    {"init_module", __NR_init_module},
#endif
#ifdef __NR_delete_module
    {"delete_module", __NR_delete_module},
#endif
#ifdef __NR_finit_module
    {"finit_module", __NR_finit_module},
#endif
#ifdef __NR_get_kernel_syms
    {"get_kernel_syms", __NR_get_kernel_syms},
#endif
#ifdef __NR_query_module
    {"query_module", __NR_query_module},
#endif
#ifdef __NR_quotactl
    {"quotactl", __NR_quotactl},
#endif
#ifdef __NR_quotactl_fd
    {"quotactl_fd", __NR_quotactl_fd},
#endif
#ifdef __NR_nfsservctl
    {"nfsservctl", __NR_nfsservctl},
#endif
#ifdef __NR_gettid
    {"gettid", __NR_gettid},
#endif
#ifdef __NR_readahead
    {"readahead", __NR_readahead},
#endif
#ifdef __NR_setxattr
    {"setxattr", __NR_setxattr},
#endif
#ifdef __NR_lsetxattr
    {"lsetxattr", __NR_lsetxattr},
#endif
#ifdef __NR_fsetxattr
    {"fsetxattr", __NR_fsetxattr},
#endif
#ifdef __NR_getxattr
    {"getxattr", __NR_getxattr},
#endif
#ifdef __NR_lgetxattr
    {"lgetxattr", __NR_lgetxattr},
#endif
#ifdef __NR_fgetxattr
    {"fgetxattr", __NR_fgetxattr},
#endif
#ifdef __NR_listxattr
    {"listxattr", __NR_listxattr},
#endif
#ifdef __NR_llistxattr
    {"llistxattr", __NR_llistxattr},
#endif
#ifdef __NR_flistxattr
    {"flistxattr", __NR_flistxattr},
#endif
#ifdef __NR_removexattr
    {"removexattr", __NR_removexattr},
#endif
#ifdef __NR_lremovexattr
    {"lremovexattr", __NR_lremovexattr},
#endif
#ifdef __NR_fremovexattr
    {"fremovexattr", __NR_fremovexattr},
#endif
#ifdef __NR_time
    {"time", __NR_time},
#endif
#ifdef __NR_futex
    {"futex", __NR_futex},
#endif
#ifdef __NR_futex_waitv
    {"futex_waitv", __NR_futex_waitv},
#endif
#ifdef __NR_sched_setaffinity
    {"sched_setaffinity", __NR_sched_setaffinity},
#endif
#ifdef __NR_sched_getaffinity
    {"sched_getaffinity", __NR_sched_getaffinity},
#endif
#ifdef __NR_set_thread_area
    {"set_thread_area", __NR_set_thread_area},
#endif
#ifdef __NR_get_thread_area
    {"get_thread_area", __NR_get_thread_area},
#endif
#ifdef __NR_io_setup
    {"io_setup", __NR_io_setup},
#endif
#ifdef __NR_io_destroy
    {"io_destroy", __NR_io_destroy},
#endif
#ifdef __NR_io_getevents
    {"io_getevents", __NR_io_getevents},
#endif
#ifdef __NR_io_submit
    {"io_submit", __NR_io_submit},
#endif
#ifdef __NR_io_cancel
    {"io_cancel", __NR_io_cancel},
#endif
#ifdef __NR_io_pgetevents
    {"io_pgetevents", __NR_io_pgetevents},
#endif
#ifdef __NR_io_uring_setup
    {"io_uring_setup", __NR_io_uring_setup},
#endif
#ifdef __NR_io_uring_enter
    {"io_uring_enter", __NR_io_uring_enter},
#endif
#ifdef __NR_io_uring_register
    {"io_uring_register", __NR_io_uring_register},
#endif
#ifdef __NR_lookup_dcookie
    {"lookup_dcookie", __NR_lookup_dcookie},
#endif
#ifdef __NR_epoll_create
    {"epoll_create", __NR_epoll_create},
#endif
#ifdef __NR_epoll_create1
    {"epoll_create1", __NR_epoll_create1},
#endif
#ifdef __NR_epoll_ctl
    {"epoll_ctl", __NR_epoll_ctl},
#endif
#ifdef __NR_epoll_wait
    {"epoll_wait", __NR_epoll_wait},
#endif
#ifdef __NR_epoll_pwait
    {"epoll_pwait", __NR_epoll_pwait},
#endif
#ifdef __NR_epoll_pwait2
    {"epoll_pwait2", __NR_epoll_pwait2},
#endif
#ifdef __NR_remap_file_pages
    {"remap_file_pages", __NR_remap_file_pages},
#endif
#ifdef __NR_set_tid_address
    {"set_tid_address", __NR_set_tid_address},
#endif
#ifdef __NR_restart_syscall
    {"restart_syscall", __NR_restart_syscall},
#endif
#ifdef __NR_fadvise64
    {"fadvise64", __NR_fadvise64},
#endif
#ifdef __NR_timer_create
    {"timer_create", __NR_timer_create},
#endif
#ifdef __NR_timer_settime
    {"timer_settime", __NR_timer_settime},
#endif
#ifdef __NR_timer_gettime
    {"timer_gettime", __NR_timer_gettime},
#endif
#ifdef __NR_timer_getoverrun
    {"timer_getoverrun", __NR_timer_getoverrun},
#endif
#ifdef __NR_timer_delete
    {"timer_delete", __NR_timer_delete},
#endif
#ifdef __NR_clock_settime
    {"clock_settime", __NR_clock_settime},
#endif
#ifdef __NR_clock_gettime
    {"clock_gettime", __NR_clock_gettime},
#endif
#ifdef __NR_clock_getres
    {"clock_getres", __NR_clock_getres},
#endif
#ifdef __NR_inotify_init
    {"inotify_init", __NR_inotify_init},
#endif
#ifdef __NR_inotify_init1
    {"inotify_init1", __NR_inotify_init1},
#endif
#ifdef __NR_inotify_add_watch
    {"inotify_add_watch", __NR_inotify_add_watch},
#endif
#ifdef __NR_inotify_rm_watch
    {"inotify_rm_watch", __NR_inotify_rm_watch},
#endif
#ifdef __NR_migrate_pages
    {"migrate_pages", __NR_migrate_pages},
#endif
#ifdef __NR_unshare
    {"unshare", __NR_unshare},
#endif
#ifdef __NR_set_robust_list
    {"set_robust_list", __NR_set_robust_list},
#endif
#ifdef __NR_get_robust_list
    {"get_robust_list", __NR_get_robust_list},
#endif
#ifdef __NR_splice
    {"splice", __NR_splice},
#endif
#ifdef __NR_tee
    {"tee", __NR_tee},
#endif
#ifdef __NR_sync_file_range
    {"sync_file_range", __NR_sync_file_range},
#endif
#ifdef __NR_vmsplice
    {"vmsplice", __NR_vmsplice},
#endif
#ifdef __NR_move_pages
    {"move_pages", __NR_move_pages},
#endif
#ifdef __NR_getcpu
    {"getcpu", __NR_getcpu},
#endif
#ifdef __NR_signalfd
    {"signalfd", __NR_signalfd},
#endif
#ifdef __NR_signalfd4
    {"signalfd4", __NR_signalfd4},
#endif
#ifdef __NR_timerfd_create
    {"timerfd_create", __NR_timerfd_create},
#endif
#ifdef __NR_timerfd_settime
    {"timerfd_settime", __NR_timerfd_settime},
#endif
#ifdef __NR_timerfd_gettime
    {"timerfd_gettime", __NR_timerfd_gettime},
#endif
#ifdef __NR_eventfd
    {"eventfd", __NR_eventfd},
#endif
#ifdef __NR_eventfd2
    {"eventfd2", __NR_eventfd2},
#endif
#ifdef __NR_fallocate
    {"fallocate", __NR_fallocate},
#endif
#ifdef __NR_perf_event_open
    {"perf_event_open", __NR_perf_event_open},
#endif
#ifdef __NR_fanotify_init
    {"fanotify_init", __NR_fanotify_init},
#endif
#ifdef __NR_fanotify_mark
    {"fanotify_mark", __NR_fanotify_mark},
#endif
#ifdef __NR_name_to_handle_at
    {"name_to_handle_at", __NR_name_to_handle_at},
#endif
#ifdef __NR_open_by_handle_at
    {"open_by_handle_at", __NR_open_by_handle_at},
#endif
#ifdef __NR_setns
    {"setns", __NR_setns},
#endif
#ifdef __NR_process_vm_readv
    {"process_vm_readv", __NR_process_vm_readv},
#endif
#ifdef __NR_process_vm_writev
    {"process_vm_writev", __NR_process_vm_writev},
#endif
#ifdef __NR_kcmp
    {"kcmp", __NR_kcmp},
#endif
#ifdef __NR_sched_setattr
    {"sched_setattr", __NR_sched_setattr},
#endif
#ifdef __NR_sched_getattr
    {"sched_getattr", __NR_sched_getattr},
#endif
#ifdef __NR_seccomp
    {"seccomp", __NR_seccomp},
#endif
#ifdef __NR_getrandom
    {"getrandom", __NR_getrandom},
#endif
#ifdef __NR_memfd_create
    {"memfd_create", __NR_memfd_create},
#endif
#ifdef __NR_memfd_secret
    {"memfd_secret", __NR_memfd_secret},
#endif
#ifdef __NR_kexec_load
    {"kexec_load", __NR_kexec_load},
#endif
#ifdef __NR_kexec_file_load
    {"kexec_file_load", __NR_kexec_file_load},
#endif
#ifdef __NR_bpf
    {"bpf", __NR_bpf},
#endif
#ifdef __NR_userfaultfd
    {"userfaultfd", __NR_userfaultfd},
#endif
#ifdef __NR_membarrier
    {"membarrier", __NR_membarrier},
#endif
#ifdef __NR_copy_file_range
    {"copy_file_range", __NR_copy_file_range},
#endif
#ifdef __NR_pkey_mprotect
    {"pkey_mprotect", __NR_pkey_mprotect},
#endif
#ifdef __NR_pkey_alloc
    {"pkey_alloc", __NR_pkey_alloc},
#endif
#ifdef __NR_pkey_free
    {"pkey_free", __NR_pkey_free},
#endif
#ifdef __NR_rseq
    {"rseq", __NR_rseq},
#endif
#ifdef __NR_pidfd_send_signal
    {"pidfd_send_signal", __NR_pidfd_send_signal},
#endif
#ifdef __NR_pidfd_open
    {"pidfd_open", __NR_pidfd_open},
#endif
#ifdef __NR_pidfd_getfd
    {"pidfd_getfd", __NR_pidfd_getfd},
#endif
#ifdef __NR_open_tree
    {"open_tree", __NR_open_tree},
#endif
#ifdef __NR_move_mount
    {"move_mount", __NR_move_mount},
#endif
#ifdef __NR_fsopen
    {"fsopen", __NR_fsopen},
#endif
#ifdef __NR_fsconfig
    {"fsconfig", __NR_fsconfig},
#endif
#ifdef __NR_fsmount
    {"fsmount", __NR_fsmount},
#endif
#ifdef __NR_fspick
    {"fspick", __NR_fspick},
#endif
#ifdef __NR_mount_setattr
    {"mount_setattr", __NR_mount_setattr},
#endif
#ifdef __NR_landlock_create_ruleset
    {"landlock_create_ruleset", __NR_landlock_create_ruleset},
#endif
#ifdef __NR_landlock_add_rule
    {"landlock_add_rule", __NR_landlock_add_rule},
#endif
#ifdef __NR_landlock_restrict_self
    {"landlock_restrict_self", __NR_landlock_restrict_self},
#endif
#ifdef __NR_process_madvise
    {"process_madvise", __NR_process_madvise},
#endif
#ifdef __NR_process_mrelease
    {"process_mrelease", __NR_process_mrelease},
#endif
#ifdef __NR_add_key
    {"add_key", __NR_add_key},
#endif
#ifdef __NR_request_key
    {"request_key", __NR_request_key},
#endif
#ifdef __NR_keyctl
    {"keyctl", __NR_keyctl},
#endif
#ifdef __NR_ioprio_set
    {"ioprio_set", __NR_ioprio_set},
#endif
#ifdef __NR_ioprio_get
    {"ioprio_get", __NR_ioprio_get},
#endif
#ifdef __NR_mbind
    {"mbind", __NR_mbind},
#endif
#ifdef __NR_set_mempolicy
    {"set_mempolicy", __NR_set_mempolicy},
#endif
#ifdef __NR_get_mempolicy
    {"get_mempolicy", __NR_get_mempolicy},
#endif
#ifdef __NR_set_mempolicy_home_node
    {"set_mempolicy_home_node", __NR_set_mempolicy_home_node},
#endif
#ifdef __NR_mq_open
    {"mq_open", __NR_mq_open},
#endif
#ifdef __NR_mq_unlink
    {"mq_unlink", __NR_mq_unlink},
#endif
#ifdef __NR_mq_timedsend
    {"mq_timedsend", __NR_mq_timedsend},
#endif
#ifdef __NR_mq_timedreceive
    {"mq_timedreceive", __NR_mq_timedreceive},
#endif
#ifdef __NR_mq_notify
    {"mq_notify", __NR_mq_notify},
#endif
#ifdef __NR_mq_getsetattr
    {"mq_getsetattr", __NR_mq_getsetattr},
#endif
#ifdef __NR_map_shadow_stack
    {"map_shadow_stack", __NR_map_shadow_stack},
#endif
#ifdef __NR_cachestat
    {"cachestat", __NR_cachestat},
#endif
#ifdef __NR_lsm_get_self_attr
    {"lsm_get_self_attr", __NR_lsm_get_self_attr},
#endif
#ifdef __NR_lsm_set_self_attr
    {"lsm_set_self_attr", __NR_lsm_set_self_attr},
#endif
#ifdef __NR_lsm_list_modules
    {"lsm_list_modules", __NR_lsm_list_modules},
#endif
#ifdef __NR_vm86
    {"vm86", __NR_vm86},
#endif
#ifdef __NR_vm86old
    {"vm86old", __NR_vm86old},
#endif
    {"", -1}
};

constexpr std::size_t kSyscallTableCount =
    (sizeof(kSyscallTable) / sizeof(kSyscallTable[0])) - 1U;

SeccompFilterInstruction make_stmt(std::uint16_t code, std::uint32_t k) noexcept {
    return SeccompFilterInstruction{code, 0U, 0U, k};
}

SeccompFilterInstruction make_jump(
    std::uint16_t code,
    std::uint32_t k,
    std::uint8_t jt,
    std::uint8_t jf
) noexcept {
    return SeccompFilterInstruction{code, jt, jf, k};
}

std::uint32_t action_to_ret_code(std::string_view action, std::optional<std::uint32_t> errno_ret) {
    if (action == "SCMP_ACT_KILL" || action == "SCMP_ACT_KILL_THREAD") {
        return SECCOMP_RET_KILL_THREAD;
    }
    if (action == "SCMP_ACT_KILL_PROCESS") {
        return SECCOMP_RET_KILL_PROCESS;
    }
    if (action == "SCMP_ACT_TRAP") {
        return SECCOMP_RET_TRAP;
    }
    if (action == "SCMP_ACT_ERRNO") {
        const std::uint32_t code = errno_ret.value_or(kDefaultErrnoEperm);
        return SECCOMP_RET_ERRNO | (code & SECCOMP_RET_DATA);
    }
    if (action == "SCMP_ACT_TRACE") {
        const std::uint32_t code = errno_ret.value_or(0U);
        return SECCOMP_RET_TRACE | (code & SECCOMP_RET_DATA);
    }
    if (action == "SCMP_ACT_LOG") {
        return SECCOMP_RET_LOG;
    }
    if (action == "SCMP_ACT_ALLOW") {
        return SECCOMP_RET_ALLOW;
    }
    throw std::runtime_error(
        "catbox: неподдерживаемое действие seccomp '" + std::string(action) + "'"
    );
}

bool contains_nul(std::string_view text) noexcept {
    return text.find('\0') != std::string_view::npos;
}

std::uint32_t read_u32_field(const nlohmann::json& obj, const char* key, std::string_view context) {
    const nlohmann::json& value = obj.at(key);
    std::uint64_t raw = 0U;
    if (value.is_number_unsigned()) {
        raw = value.get<std::uint64_t>();
    } else if (value.is_number_integer()) {
        const std::int64_t signed_val = value.get<std::int64_t>();
        if (signed_val < 0) {
            throw std::runtime_error(
                "catbox: поле '" + std::string(context) + "." + key + "' должно быть неотрицательным целым числом"
            );
        }
        raw = static_cast<std::uint64_t>(signed_val);
    } else {
        throw std::runtime_error(
            "catbox: поле '" + std::string(context) + "." + key + "' должно быть неотрицательным целым числом"
        );
    }
    if (raw > static_cast<std::uint64_t>(std::numeric_limits<std::uint32_t>::max())) {
        throw std::runtime_error(
            "catbox: значение '" + std::string(context) + "." + key + "' выходит за пределы uint32"
        );
    }
    return static_cast<std::uint32_t>(raw);
}

std::uint64_t read_u64_field(const nlohmann::json& obj, const char* key, std::string_view context) {
    const nlohmann::json& value = obj.at(key);
    if (value.is_number_unsigned()) {
        return value.get<std::uint64_t>();
    }
    if (value.is_number_integer()) {
        const std::int64_t signed_val = value.get<std::int64_t>();
        if (signed_val >= 0) {
            return static_cast<std::uint64_t>(signed_val);
        }
    }
    throw std::runtime_error(
        "catbox: поле '" + std::string(context) + "." + key + "' должно быть неотрицательным целым числом"
    );
}

OciSeccomp parse_seccomp_json_impl(const nlohmann::json& seccomp_json) {
    if (!seccomp_json.is_object()) {
        throw std::runtime_error("catbox: профиль seccomp должен быть JSON-объектом");
    }

    OciSeccomp profile;
    if (!seccomp_json.contains("defaultAction") || !seccomp_json.at("defaultAction").is_string()) {
        throw std::runtime_error("catbox: в seccomp отсутствует обязательное строковое поле 'defaultAction'");
    }
    profile.default_action = seccomp_json.at("defaultAction").get<std::string>();

    if (seccomp_json.contains("defaultErrnoRet") && !seccomp_json.at("defaultErrnoRet").is_null()) {
        profile.default_errno_ret = read_u32_field(seccomp_json, "defaultErrnoRet", "linux.seccomp");
    }

    if (seccomp_json.contains("architectures") && !seccomp_json.at("architectures").is_null()) {
        const nlohmann::json& arch_arr = seccomp_json.at("architectures");
        if (!arch_arr.is_array()) {
            throw std::runtime_error("catbox: поле 'linux.seccomp.architectures' должно быть массивом строк");
        }
        profile.architectures.reserve(arch_arr.size());
        for (const nlohmann::json& item : arch_arr) {
            if (!item.is_string()) {
                throw std::runtime_error(
                    "catbox: все элементы 'linux.seccomp.architectures' должны быть строками"
                );
            }
            profile.architectures.push_back(item.get<std::string>());
        }
    }

    if (seccomp_json.contains("syscalls") && !seccomp_json.at("syscalls").is_null()) {
        const nlohmann::json& syscalls_arr = seccomp_json.at("syscalls");
        if (!syscalls_arr.is_array()) {
            throw std::runtime_error("catbox: поле 'linux.seccomp.syscalls' должно быть массивом");
        }
        profile.syscalls.reserve(syscalls_arr.size());
        for (const nlohmann::json& entry : syscalls_arr) {
            if (!entry.is_object()) {
                throw std::runtime_error(
                    "catbox: элемент 'linux.seccomp.syscalls' должен быть JSON-объектом"
                );
            }
            OciSeccompSyscall rule;
            if (!entry.contains("names") || !entry.at("names").is_array()) {
                throw std::runtime_error(
                    "catbox: в 'linux.seccomp.syscalls[]' отсутствует массив 'names'"
                );
            }
            const nlohmann::json& names_arr = entry.at("names");
            rule.names.reserve(names_arr.size());
            for (const nlohmann::json& name_item : names_arr) {
                if (!name_item.is_string()) {
                    throw std::runtime_error(
                        "catbox: все элементы 'linux.seccomp.syscalls[].names' должны быть строками"
                    );
                }
                rule.names.push_back(name_item.get<std::string>());
            }

            if (!entry.contains("action") || !entry.at("action").is_string()) {
                throw std::runtime_error(
                    "catbox: в 'linux.seccomp.syscalls[]' отсутствует строковое поле 'action'"
                );
            }
            rule.action = entry.at("action").get<std::string>();

            if (entry.contains("errnoRet") && !entry.at("errnoRet").is_null()) {
                rule.errno_ret = read_u32_field(entry, "errnoRet", "linux.seccomp.syscalls[]");
            }

            if (entry.contains("args") && !entry.at("args").is_null()) {
                const nlohmann::json& args_arr = entry.at("args");
                if (!args_arr.is_array()) {
                    throw std::runtime_error(
                        "catbox: поле 'linux.seccomp.syscalls[].args' должно быть массивом"
                    );
                }
                rule.args.reserve(args_arr.size());
                for (const nlohmann::json& arg_item : args_arr) {
                    if (!arg_item.is_object()) {
                        throw std::runtime_error(
                            "catbox: элемент 'linux.seccomp.syscalls[].args' должен быть JSON-объектом"
                        );
                    }
                    if (!arg_item.contains("index") || !arg_item.contains("value") ||
                        !arg_item.contains("op") || !arg_item.at("op").is_string()) {
                        throw std::runtime_error(
                            "catbox: в 'linux.seccomp.syscalls[].args[]' обязательны поля 'index', 'value', 'op'"
                        );
                    }
                    OciSeccompArg arg;
                    arg.index = read_u32_field(arg_item, "index", "linux.seccomp.syscalls[].args[]");
                    arg.value = read_u64_field(arg_item, "value", "linux.seccomp.syscalls[].args[]");
                    if (arg_item.contains("valueTwo") && !arg_item.at("valueTwo").is_null()) {
                        arg.value_two = read_u64_field(arg_item, "valueTwo", "linux.seccomp.syscalls[].args[]");
                    }
                    arg.op = arg_item.at("op").get<std::string>();
                    rule.args.push_back(std::move(arg));
                }
            }

            profile.syscalls.push_back(std::move(rule));
        }
    }

    validate_seccomp_profile(profile);
    return profile;
}

struct PatchableInsn {
    SeccompFilterInstruction insn;
    bool jt_is_miss = false;
    bool jf_is_miss = false;
};

void append_conditional_rule(
    std::vector<SeccompFilterInstruction>& out,
    std::uint32_t nr,
    const std::vector<OciSeccompArg>& args,
    std::uint32_t rule_ret
) {
    for (const OciSeccompArg& arg : args) {
        if (arg.op == "SCMP_CMP_MASKED_EQ" && (arg.value_two & ~arg.value) != 0ULL) {
            return;
        }
    }

    std::vector<PatchableInsn> block;
    block.reserve(2U + args.size() * 6U + 1U);

    block.push_back({make_stmt(BPF_LD | BPF_W | BPF_ABS, kOffsetNr), false, false});
    block.push_back({make_jump(BPF_JMP | BPF_JEQ | BPF_K, nr, 0U, 0U), false, true});

    for (const OciSeccompArg& arg : args) {
        const std::uint32_t base_off = kOffsetArgs + arg.index * 8U;
#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
        const std::uint32_t hi_off = base_off;
        const std::uint32_t lo_off = base_off + 4U;
#else
        const std::uint32_t lo_off = base_off;
        const std::uint32_t hi_off = base_off + 4U;
#endif
        const std::uint32_t val_hi = static_cast<std::uint32_t>(arg.value >> 32U);
        const std::uint32_t val_lo = static_cast<std::uint32_t>(arg.value & 0xFFFFFFFFULL);

        if (arg.op == "SCMP_CMP_EQ") {
            block.push_back({make_stmt(BPF_LD | BPF_W | BPF_ABS, hi_off), false, false});
            block.push_back({make_jump(BPF_JMP | BPF_JEQ | BPF_K, val_hi, 0U, 0U), false, true});
            block.push_back({make_stmt(BPF_LD | BPF_W | BPF_ABS, lo_off), false, false});
            block.push_back({make_jump(BPF_JMP | BPF_JEQ | BPF_K, val_lo, 0U, 0U), false, true});
        } else if (arg.op == "SCMP_CMP_NE") {
            block.push_back({make_stmt(BPF_LD | BPF_W | BPF_ABS, hi_off), false, false});
            block.push_back({make_jump(BPF_JMP | BPF_JEQ | BPF_K, val_hi, 0U, 2U), false, false});
            block.push_back({make_stmt(BPF_LD | BPF_W | BPF_ABS, lo_off), false, false});
            block.push_back({make_jump(BPF_JMP | BPF_JEQ | BPF_K, val_lo, 0U, 0U), true, false});
        } else if (arg.op == "SCMP_CMP_GT") {
            block.push_back({make_stmt(BPF_LD | BPF_W | BPF_ABS, hi_off), false, false});
            block.push_back({make_jump(BPF_JMP | BPF_JGT | BPF_K, val_hi, 3U, 0U), false, false});
            block.push_back({make_jump(BPF_JMP | BPF_JEQ | BPF_K, val_hi, 0U, 0U), false, true});
            block.push_back({make_stmt(BPF_LD | BPF_W | BPF_ABS, lo_off), false, false});
            block.push_back({make_jump(BPF_JMP | BPF_JGT | BPF_K, val_lo, 0U, 0U), false, true});
        } else if (arg.op == "SCMP_CMP_GE") {
            block.push_back({make_stmt(BPF_LD | BPF_W | BPF_ABS, hi_off), false, false});
            block.push_back({make_jump(BPF_JMP | BPF_JGT | BPF_K, val_hi, 3U, 0U), false, false});
            block.push_back({make_jump(BPF_JMP | BPF_JEQ | BPF_K, val_hi, 0U, 0U), false, true});
            block.push_back({make_stmt(BPF_LD | BPF_W | BPF_ABS, lo_off), false, false});
            block.push_back({make_jump(BPF_JMP | BPF_JGE | BPF_K, val_lo, 0U, 0U), false, true});
        } else if (arg.op == "SCMP_CMP_LT") {
            block.push_back({make_stmt(BPF_LD | BPF_W | BPF_ABS, hi_off), false, false});
            block.push_back({make_jump(BPF_JMP | BPF_JGT | BPF_K, val_hi, 0U, 0U), true, false});
            block.push_back({make_jump(BPF_JMP | BPF_JEQ | BPF_K, val_hi, 0U, 2U), false, false});
            block.push_back({make_stmt(BPF_LD | BPF_W | BPF_ABS, lo_off), false, false});
            block.push_back({make_jump(BPF_JMP | BPF_JGE | BPF_K, val_lo, 0U, 0U), true, false});
        } else if (arg.op == "SCMP_CMP_LE") {
            block.push_back({make_stmt(BPF_LD | BPF_W | BPF_ABS, hi_off), false, false});
            block.push_back({make_jump(BPF_JMP | BPF_JGT | BPF_K, val_hi, 0U, 0U), true, false});
            block.push_back({make_jump(BPF_JMP | BPF_JEQ | BPF_K, val_hi, 0U, 2U), false, false});
            block.push_back({make_stmt(BPF_LD | BPF_W | BPF_ABS, lo_off), false, false});
            block.push_back({make_jump(BPF_JMP | BPF_JGT | BPF_K, val_lo, 0U, 0U), true, false});
        } else if (arg.op == "SCMP_CMP_MASKED_EQ") {
            const std::uint32_t target_hi = static_cast<std::uint32_t>(arg.value_two >> 32U);
            const std::uint32_t target_lo = static_cast<std::uint32_t>(arg.value_two & 0xFFFFFFFFULL);
            block.push_back({make_stmt(BPF_LD | BPF_W | BPF_ABS, hi_off), false, false});
            block.push_back({make_stmt(BPF_ALU | BPF_AND | BPF_K, val_hi), false, false});
            block.push_back({make_jump(BPF_JMP | BPF_JEQ | BPF_K, target_hi, 0U, 0U), false, true});
            block.push_back({make_stmt(BPF_LD | BPF_W | BPF_ABS, lo_off), false, false});
            block.push_back({make_stmt(BPF_ALU | BPF_AND | BPF_K, val_lo), false, false});
            block.push_back({make_jump(BPF_JMP | BPF_JEQ | BPF_K, target_lo, 0U, 0U), false, true});
        }
    }

    block.push_back({make_stmt(BPF_RET | BPF_K, rule_ret), false, false});

    const std::size_t end_idx = block.size();
    for (std::size_t idx = 0; idx < block.size(); ++idx) {
        PatchableInsn& entry = block[idx];
        if (entry.jt_is_miss || entry.jf_is_miss) {
            const std::size_t dist = end_idx - idx - 1U;
            if (dist > 255U) {
                throw std::runtime_error(
                    "catbox: правило seccomp содержит слишком много аргументов для cBPF-перехода"
                );
            }
            if (entry.jt_is_miss) {
                entry.insn.jt = static_cast<std::uint8_t>(dist);
            }
            if (entry.jf_is_miss) {
                entry.insn.jf = static_cast<std::uint8_t>(dist);
            }
        }
        out.push_back(entry.insn);
    }
}

struct NrActionPair {
    std::uint32_t nr = 0;
    std::size_t order = 0;
    std::uint32_t ret_code = 0;
};

constexpr std::uintmax_t kMaxSeccompFileBytes = 4ULL * 1024ULL * 1024ULL;
constexpr std::uint32_t kDefaultErrnoEnosys =
#ifdef ENOSYS
    static_cast<std::uint32_t>(ENOSYS);
#else
    38U;
#endif

std::vector<SeccompFilterInstruction> build_bst_bpf(
    const std::vector<NrActionPair>& entries,
    std::size_t lo,
    std::size_t hi,
    std::uint32_t default_ret
) {
    if (lo > hi) {
        return {make_stmt(BPF_RET | BPF_K, default_ret)};
    }
    if (lo == hi) {
        return {
            make_jump(BPF_JMP | BPF_JEQ | BPF_K, entries[lo].nr, 0U, 1U),
            make_stmt(BPF_RET | BPF_K, entries[lo].ret_code),
            make_stmt(BPF_RET | BPF_K, default_ret)
        };
    }

    const std::size_t mid = lo + (hi - lo + 1U) / 2U;
    const std::vector<SeccompFilterInstruction> left = build_bst_bpf(entries, lo, mid - 1U, default_ret);
    const std::vector<SeccompFilterInstruction> right = build_bst_bpf(entries, mid, hi, default_ret);

    std::vector<SeccompFilterInstruction> result;
    const std::size_t left_len = left.size();
    if (left_len <= 255U) {
        result.reserve(1U + left_len + right.size());
        result.push_back(make_jump(
            BPF_JMP | BPF_JGE | BPF_K,
            entries[mid].nr,
            static_cast<std::uint8_t>(left_len),
            0U
        ));
    } else {
        result.reserve(2U + left_len + right.size());
        result.push_back(make_jump(BPF_JMP | BPF_JGE | BPF_K, entries[mid].nr, 0U, 1U));
        result.push_back(make_stmt(BPF_JMP | BPF_JA, static_cast<std::uint32_t>(left_len)));
    }
    result.insert(result.end(), left.begin(), left.end());
    result.insert(result.end(), right.begin(), right.end());
    return result;
}

}

std::uint32_t host_seccomp_audit_arch() noexcept {
#if defined(__x86_64__)
    return static_cast<std::uint32_t>(AUDIT_ARCH_X86_64);
#elif defined(__aarch64__)
    return static_cast<std::uint32_t>(AUDIT_ARCH_AARCH64);
#elif defined(__riscv) && (__riscv_xlen == 64)
    return static_cast<std::uint32_t>(AUDIT_ARCH_RISCV64);
#elif defined(__i386__)
    return static_cast<std::uint32_t>(AUDIT_ARCH_I386);
#elif defined(__arm__)
    return static_cast<std::uint32_t>(AUDIT_ARCH_ARM);
#else
    return static_cast<std::uint32_t>(AUDIT_ARCH_X86_64);
#endif
}

std::string_view host_oci_seccomp_arch() noexcept {
#if defined(__x86_64__)
    return "SCMP_ARCH_X86_64";
#elif defined(__aarch64__)
    return "SCMP_ARCH_AARCH64";
#elif defined(__riscv) && (__riscv_xlen == 64)
    return "SCMP_ARCH_RISCV64";
#elif defined(__i386__)
    return "SCMP_ARCH_X86";
#elif defined(__arm__)
    return "SCMP_ARCH_ARM";
#else
    return "SCMP_ARCH_X86_64";
#endif
}

bool is_valid_seccomp_action(std::string_view action) noexcept {
    return action == "SCMP_ACT_KILL" ||
           action == "SCMP_ACT_KILL_THREAD" ||
           action == "SCMP_ACT_KILL_PROCESS" ||
           action == "SCMP_ACT_TRAP" ||
           action == "SCMP_ACT_ERRNO" ||
           action == "SCMP_ACT_TRACE" ||
           action == "SCMP_ACT_LOG" ||
           action == "SCMP_ACT_ALLOW";
}

bool is_valid_seccomp_arch(std::string_view arch) noexcept {
    return arch == "SCMP_ARCH_X86_64" ||
           arch == "SCMP_ARCH_X86" ||
           arch == "SCMP_ARCH_X32" ||
           arch == "SCMP_ARCH_AARCH64" ||
           arch == "SCMP_ARCH_ARM" ||
           arch == "SCMP_ARCH_RISCV64" ||
           arch == "SCMP_ARCH_PPC64LE" ||
           arch == "SCMP_ARCH_S390X" ||
           arch == "SCMP_ARCH_MIPS" ||
           arch == "SCMP_ARCH_MIPS64" ||
           arch == "SCMP_ARCH_LOONGARCH64";
}

bool is_valid_seccomp_op(std::string_view op) noexcept {
    return op == "SCMP_CMP_NE" ||
           op == "SCMP_CMP_LT" ||
           op == "SCMP_CMP_LE" ||
           op == "SCMP_CMP_EQ" ||
           op == "SCMP_CMP_GE" ||
           op == "SCMP_CMP_GT" ||
           op == "SCMP_CMP_MASKED_EQ";
}

bool is_valid_syscall_name_format(std::string_view name) noexcept {
    if (name.empty() || name.size() > 64U || contains_nul(name)) {
        return false;
    }
    const char first = name.front();
    if (!((first >= 'a' && first <= 'z') || first == '_')) {
        return false;
    }
    for (char ch : name) {
        if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_')) {
            return false;
        }
    }
    return true;
}

std::optional<int> resolve_syscall_number(std::string_view name) noexcept {
    if (name.empty()) {
        return std::nullopt;
    }
    static const std::vector<SyscallEntry> sorted_table = []() {
        std::vector<SyscallEntry> tbl(kSyscallTable, kSyscallTable + kSyscallTableCount);
        std::sort(
            tbl.begin(),
            tbl.end(),
            [](const SyscallEntry& a, const SyscallEntry& b) noexcept {
                return a.name < b.name;
            }
        );
        return tbl;
    }();
    const auto it = std::lower_bound(
        sorted_table.begin(),
        sorted_table.end(),
        name,
        [](const SyscallEntry& entry, std::string_view target) noexcept {
            return entry.name < target;
        }
    );
    if (it != sorted_table.end() && it->name == name) {
        return it->nr;
    }
    return std::nullopt;
}

OciSeccomp default_seccomp_profile() {
    OciSeccomp profile;
    profile.default_action = "SCMP_ACT_ALLOW";
    profile.architectures = {std::string(host_oci_seccomp_arch())};

    OciSeccompSyscall blocked;
    blocked.action = "SCMP_ACT_ERRNO";
    blocked.errno_ret = kDefaultErrnoEperm;
    blocked.names = {
        "_sysctl",
        "acct",
        "add_key",
        "bpf",
        "clock_adjtime",
        "clock_settime",
        "create_module",
        "delete_module",
        "finit_module",
        "fsconfig",
        "fsmount",
        "fsopen",
        "fspick",
        "get_kernel_syms",
        "init_module",
        "io_uring_enter",
        "io_uring_register",
        "io_uring_setup",
        "ioperm",
        "iopl",
        "kcmp",
        "kexec_file_load",
        "kexec_load",
        "keyctl",
        "lookup_dcookie",
        "memfd_secret",
        "modify_ldt",
        "mount",
        "mount_setattr",
        "move_mount",
        "name_to_handle_at",
        "nfsservctl",
        "open_by_handle_at",
        "open_tree",
        "perf_event_open",
        "pivot_root",
        "process_vm_readv",
        "process_vm_writev",
        "ptrace",
        "query_module",
        "quotactl",
        "quotactl_fd",
        "reboot",
        "request_key",
        "setns",
        "settimeofday",
        "swapoff",
        "swapon",
        "sysfs",
        "syslog",
        "umount",
        "umount2",
        "unshare",
        "uselib",
        "userfaultfd",
        "ustat",
        "vhangup",
        "vm86",
        "vm86old"
    };
    profile.syscalls.push_back(std::move(blocked));

    OciSeccompSyscall clone3_enosys;
    clone3_enosys.action = "SCMP_ACT_ERRNO";
    clone3_enosys.errno_ret = kDefaultErrnoEnosys;
    clone3_enosys.names = {"clone3"};
    profile.syscalls.push_back(std::move(clone3_enosys));

    constexpr std::uint64_t kBlockedCloneNsFlags[] = {
        0x00020000ULL,
        0x02000000ULL,
        0x04000000ULL,
        0x08000000ULL,
        0x10000000ULL,
        0x20000000ULL,
        0x40000000ULL
    };
    for (const std::uint64_t ns_flag : kBlockedCloneNsFlags) {
        OciSeccompSyscall clone_ns_rule;
        clone_ns_rule.names = {"clone"};
        clone_ns_rule.action = "SCMP_ACT_ERRNO";
        clone_ns_rule.errno_ret = kDefaultErrnoEperm;
        clone_ns_rule.args.push_back(OciSeccompArg{0U, ns_flag, ns_flag, "SCMP_CMP_MASKED_EQ"});
        profile.syscalls.push_back(std::move(clone_ns_rule));
    }

    return profile;
}

void validate_seccomp_profile(const OciSeccomp& profile) {
    if (contains_nul(profile.default_action) || !is_valid_seccomp_action(profile.default_action)) {
        if (profile.default_action == "SCMP_ACT_NOTIFY") {
            throw std::runtime_error("catbox: действие seccomp 'SCMP_ACT_NOTIFY' пока не поддерживается");
        }
        throw std::runtime_error(
            "catbox: недопустимое действие linux.seccomp.defaultAction: '" + profile.default_action + "'"
        );
    }

    if (profile.default_errno_ret.has_value()) {
        const std::uint32_t max_ret = (profile.default_action == "SCMP_ACT_TRACE")
            ? static_cast<std::uint32_t>(SECCOMP_RET_DATA)
            : kMaxErrnoRet;
        if (*profile.default_errno_ret > max_ret) {
            throw std::runtime_error(
                "catbox: значение linux.seccomp.defaultErrnoRet должно быть в диапазоне 0.." +
                std::to_string(max_ret)
            );
        }
    }

    for (const std::string& arch : profile.architectures) {
        if (contains_nul(arch) || !is_valid_seccomp_arch(arch)) {
            throw std::runtime_error(
                "catbox: неизвестная архитектура в linux.seccomp.architectures: '" + arch + "'"
            );
        }
    }

    for (const OciSeccompSyscall& rule : profile.syscalls) {
        if (rule.names.empty()) {
            throw std::runtime_error(
                "catbox: массив linux.seccomp.syscalls[].names не может быть пустым"
            );
        }
        for (const std::string& name : rule.names) {
            if (!is_valid_syscall_name_format(name)) {
                throw std::runtime_error(
                    "catbox: недопустимое имя системного вызова в linux.seccomp: '" + name + "'"
                );
            }
        }
        if (contains_nul(rule.action) || !is_valid_seccomp_action(rule.action)) {
            if (rule.action == "SCMP_ACT_NOTIFY") {
                throw std::runtime_error(
                    "catbox: действие seccomp 'SCMP_ACT_NOTIFY' пока не поддерживается"
                );
            }
            throw std::runtime_error(
                "catbox: недопустимое действие в linux.seccomp.syscalls[].action: '" + rule.action + "'"
            );
        }
        if (rule.errno_ret.has_value()) {
            const std::uint32_t max_ret = (rule.action == "SCMP_ACT_TRACE")
                ? static_cast<std::uint32_t>(SECCOMP_RET_DATA)
                : kMaxErrnoRet;
            if (*rule.errno_ret > max_ret) {
                throw std::runtime_error(
                    "catbox: значение linux.seccomp.syscalls[].errnoRet должно быть в диапазоне 0.." +
                    std::to_string(max_ret)
                );
            }
        }
        for (const OciSeccompArg& arg : rule.args) {
            if (arg.index > 5U) {
                throw std::runtime_error(
                    "catbox: индекс аргумента seccomp должен быть в диапазоне 0..5"
                );
            }
            if (contains_nul(arg.op) || !is_valid_seccomp_op(arg.op)) {
                throw std::runtime_error(
                    "catbox: неизвестный оператор аргумента seccomp: '" + arg.op + "'"
                );
            }
        }
    }
}

OciSeccomp parse_seccomp_json_object(const nlohmann::json& seccomp_json) {
    return parse_seccomp_json_impl(seccomp_json);
}

OciSeccomp parse_oci_seccomp_json(std::string_view json_text) {
    nlohmann::json doc;
    try {
        doc = nlohmann::json::parse(json_text.begin(), json_text.end());
    } catch (const nlohmann::json::exception& e) {
        throw std::runtime_error(
            std::string("catbox: ошибка разбора JSON профиля seccomp: ") + e.what()
        );
    }
    return parse_seccomp_json_impl(doc);
}

OciSeccomp parse_seccomp_profile_json(std::string_view json_text) {
    nlohmann::json doc;
    try {
        doc = nlohmann::json::parse(json_text.begin(), json_text.end());
    } catch (const nlohmann::json::exception& e) {
        throw std::runtime_error(
            std::string("catbox: ошибка разбора JSON профиля seccomp: ") + e.what()
        );
    }
    if (!doc.is_object()) {
        throw std::runtime_error("catbox: профиль seccomp должен быть JSON-объектом");
    }
    if (!doc.contains("defaultAction") && doc.contains("seccomp")) {
        return parse_seccomp_json_impl(doc.at("seccomp"));
    }
    return parse_seccomp_json_impl(doc);
}

OciSeccomp load_seccomp_profile_file(const std::filesystem::path& file_path) {
    if (file_path.empty()) {
        throw std::runtime_error("catbox: путь к файлу профиля seccomp не может быть пустым");
    }
    std::error_code ec;
    if (!std::filesystem::exists(file_path, ec) || ec) {
        throw std::runtime_error(
            "catbox: файл профиля seccomp не найден: '" + file_path.string() + "'"
        );
    }
    if (!std::filesystem::is_regular_file(file_path, ec) || ec) {
        throw std::runtime_error(
            "catbox: путь профиля seccomp '" + file_path.string() + "' не является обычным файлом"
        );
    }
    const std::uintmax_t file_bytes = std::filesystem::file_size(file_path, ec);
    if (ec) {
        throw std::runtime_error(
            "catbox: не удалось определить размер файла профиля seccomp '" + file_path.string() + "'"
        );
    }
    if (file_bytes > kMaxSeccompFileBytes) {
        throw std::runtime_error(
            "catbox: файл профиля seccomp превышает допустимый размер 4 MiB: '" + file_path.string() + "'"
        );
    }
    std::ifstream in(file_path, std::ios::binary);
    if (!in.is_open()) {
        throw std::runtime_error(
            "catbox: не удалось открыть файл профиля seccomp '" + file_path.string() + "'"
        );
    }
    std::string content;
    content.reserve(static_cast<std::size_t>(file_bytes));
    char chunk[8192];
    while (in.read(chunk, sizeof(chunk)) || in.gcount() > 0) {
        const std::size_t got = static_cast<std::size_t>(in.gcount());
        if (content.size() + got > static_cast<std::size_t>(kMaxSeccompFileBytes)) {
            throw std::runtime_error(
                "catbox: файл профиля seccomp превышает допустимый размер 4 MiB: '" + file_path.string() + "'"
            );
        }
        content.append(chunk, got);
    }
    if (in.bad()) {
        throw std::runtime_error(
            "catbox: ошибка чтения файла профиля seccomp '" + file_path.string() + "'"
        );
    }
    return parse_seccomp_profile_json(content);
}

std::vector<SeccompFilterInstruction> compile_seccomp_bpf(const OciSeccomp& profile) {
    validate_seccomp_profile(profile);

    const std::string_view native_arch = host_oci_seccomp_arch();
    if (!profile.architectures.empty()) {
        bool native_supported = false;
        for (const std::string& arch : profile.architectures) {
            if (arch == native_arch) {
                native_supported = true;
                break;
            }
        }
        if (!native_supported) {
            throw std::runtime_error(
                "catbox: профиль linux.seccomp.architectures не включает архитектуру хоста '" +
                std::string(native_arch) + "'"
            );
        }
    }

    const std::uint32_t default_ret = action_to_ret_code(profile.default_action, profile.default_errno_ret);

    std::vector<SeccompFilterInstruction> program;
    program.reserve(256U);

    program.push_back(make_stmt(BPF_LD | BPF_W | BPF_ABS, kOffsetArch));
    program.push_back(make_jump(BPF_JMP | BPF_JEQ | BPF_K, host_seccomp_audit_arch(), 1U, 0U));
    program.push_back(make_stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
    program.push_back(make_stmt(BPF_LD | BPF_W | BPF_ABS, kOffsetNr));

#if defined(__x86_64__)
    const std::uint32_t x32_ret =
        (default_ret == SECCOMP_RET_ALLOW || default_ret == SECCOMP_RET_LOG)
            ? (SECCOMP_RET_ERRNO | kDefaultErrnoEperm)
            : default_ret;
    program.push_back(make_jump(BPF_JMP | BPF_JGE | BPF_K, kX32SyscallBit, 0U, 1U));
    program.push_back(make_stmt(BPF_RET | BPF_K, x32_ret));
#endif

    bool emitted_conditional = false;
    for (const OciSeccompSyscall& rule : profile.syscalls) {
        if (rule.args.empty()) {
            continue;
        }
        const std::uint32_t rule_ret = action_to_ret_code(rule.action, rule.errno_ret);
        for (const std::string& name : rule.names) {
            const std::optional<int> nr = resolve_syscall_number(name);
            if (!nr.has_value() || *nr < 0) {
                continue;
            }
            const std::size_t before = program.size();
            append_conditional_rule(program, static_cast<std::uint32_t>(*nr), rule.args, rule_ret);
            if (program.size() > before) {
                emitted_conditional = true;
            }
        }
    }

    if (emitted_conditional) {
        program.push_back(make_stmt(BPF_LD | BPF_W | BPF_ABS, kOffsetNr));
    }

    std::vector<NrActionPair> unconditional;
    std::size_t order_counter = 0U;
    for (const OciSeccompSyscall& rule : profile.syscalls) {
        if (!rule.args.empty()) {
            continue;
        }
        const std::uint32_t rule_ret = action_to_ret_code(rule.action, rule.errno_ret);
        for (const std::string& name : rule.names) {
            const std::optional<int> nr = resolve_syscall_number(name);
            if (!nr.has_value() || *nr < 0) {
                continue;
            }
            unconditional.push_back(NrActionPair{
                static_cast<std::uint32_t>(*nr),
                order_counter++,
                rule_ret
            });
        }
    }

    std::sort(
        unconditional.begin(),
        unconditional.end(),
        [](const NrActionPair& a, const NrActionPair& b) noexcept {
            if (a.nr != b.nr) {
                return a.nr < b.nr;
            }
            return a.order < b.order;
        }
    );

    std::vector<NrActionPair> active_entries;
    active_entries.reserve(unconditional.size());
    for (std::size_t idx = 0U; idx < unconditional.size(); ++idx) {
        const bool is_last_for_nr =
            (idx + 1U == unconditional.size()) || (unconditional[idx + 1U].nr != unconditional[idx].nr);
        if (is_last_for_nr && unconditional[idx].ret_code != default_ret) {
            active_entries.push_back(unconditional[idx]);
        }
    }

    if (active_entries.empty()) {
        program.push_back(make_stmt(BPF_RET | BPF_K, default_ret));
    } else {
        const std::vector<SeccompFilterInstruction> tree =
            build_bst_bpf(active_entries, 0U, active_entries.size() - 1U, default_ret);
        program.insert(program.end(), tree.begin(), tree.end());
    }

    if (program.size() > static_cast<std::size_t>(BPF_MAXINSNS)) {
        throw std::runtime_error(
            "catbox: размер скомпилированного cBPF-фильтра seccomp превышает лимит ядра (" +
            std::to_string(program.size()) + " > " + std::to_string(BPF_MAXINSNS) + ")"
        );
    }

    return program;
}

std::uint32_t evaluate_seccomp_bpf(
    const std::vector<SeccompFilterInstruction>& program,
    int syscall_nr,
    std::uint32_t arch,
    const std::uint64_t args[6]
) {
    unsigned char data_buf[64]{};
    const std::uint32_t nr_u32 = static_cast<std::uint32_t>(syscall_nr);
    std::memcpy(data_buf + kOffsetNr, &nr_u32, sizeof(nr_u32));
    std::memcpy(data_buf + kOffsetArch, &arch, sizeof(arch));
    if (args != nullptr) {
        for (std::size_t i = 0; i < 6U; ++i) {
            std::memcpy(data_buf + kOffsetArgs + i * 8U, &args[i], sizeof(std::uint64_t));
        }
    }

    std::uint32_t acc = 0U;
    std::size_t pc = 0U;
    while (pc < program.size()) {
        const SeccompFilterInstruction& insn = program[pc];
        switch (insn.code) {
            case (BPF_LD | BPF_W | BPF_ABS): {
                if (insn.k > 60U || (insn.k % 4U) != 0U) {
                    throw std::runtime_error("catbox: некорректное смещение BPF_LD в seccomp-программе");
                }
                std::memcpy(&acc, data_buf + insn.k, sizeof(acc));
                ++pc;
                break;
            }
            case (BPF_ALU | BPF_AND | BPF_K): {
                acc &= insn.k;
                ++pc;
                break;
            }
            case (BPF_JMP | BPF_JA): {
                const std::size_t remaining = program.size() - pc - 1U;
                if (static_cast<std::size_t>(insn.k) >= remaining) {
                    throw std::runtime_error("catbox: выход за пределы cBPF-программы seccomp при BPF_JA");
                }
                pc += 1U + static_cast<std::size_t>(insn.k);
                break;
            }
            case (BPF_JMP | BPF_JEQ | BPF_K): {
                pc += 1U + static_cast<std::size_t>(acc == insn.k ? insn.jt : insn.jf);
                break;
            }
            case (BPF_JMP | BPF_JGT | BPF_K): {
                pc += 1U + static_cast<std::size_t>(acc > insn.k ? insn.jt : insn.jf);
                break;
            }
            case (BPF_JMP | BPF_JGE | BPF_K): {
                pc += 1U + static_cast<std::size_t>(acc >= insn.k ? insn.jt : insn.jf);
                break;
            }
            case (BPF_RET | BPF_K): {
                return insn.k;
            }
            default: {
                throw std::runtime_error("catbox: неподдерживаемая инструкция в cBPF-программе seccomp");
            }
        }
    }

    throw std::runtime_error("catbox: cBPF-программа seccomp завершилась без инструкции BPF_RET");
}

void install_seccomp_bpf(
    const std::vector<SeccompFilterInstruction>& program,
    std::string_view default_action,
    bool verbose
) {
    if (program.empty() || program.size() > static_cast<std::size_t>(BPF_MAXINSNS)) {
        throw std::runtime_error("catbox: недопустимый размер программы фильтра seccomp");
    }

#if defined(__linux__)
    std::vector<struct sock_filter> raw_filter;
    raw_filter.reserve(program.size());
    for (const SeccompFilterInstruction& insn : program) {
        struct sock_filter sf{};
        sf.code = insn.code;
        sf.jt = insn.jt;
        sf.jf = insn.jf;
        sf.k = insn.k;
        raw_filter.push_back(sf);
    }

    struct sock_fprog prog{};
    prog.len = static_cast<unsigned short>(raw_filter.size());
    prog.filter = raw_filter.data();

    long rc = -1;
#ifdef SYS_seccomp
    rc = ::syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0UL, &prog);
    if (rc < 0 && errno == ENOSYS) {
        rc = ::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
    }
#else
    rc = ::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
#endif
    if (rc < 0) {
        throw std::runtime_error(
            "seccomp(SECCOMP_SET_MODE_FILTER): " + std::string(std::strerror(errno))
        );
    }

    if (verbose) {
        std::cerr << "catbox [info]: установлен фильтр системных вызовов seccomp (инструкций BPF: "
                  << program.size() << ", defaultAction=" << default_action << ")\n";
    }
#else
    (void)default_action;
    (void)verbose;
    throw std::runtime_error("catbox: seccomp поддерживается только в Linux");
#endif
}

void apply_seccomp_profile(const OciSeccomp& profile, bool verbose) {
    const std::vector<SeccompFilterInstruction> program = compile_seccomp_bpf(profile);
    install_seccomp_bpf(program, profile.default_action, verbose);
}

}
