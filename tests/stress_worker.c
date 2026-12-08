#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/shm.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef PR_SET_NO_NEW_PRIVS
#define PR_SET_NO_NEW_PRIVS 38
#endif
#ifndef PR_GET_NO_NEW_PRIVS
#define PR_GET_NO_NEW_PRIVS 39
#endif
#ifndef CLONE_NEWUSER
#define CLONE_NEWUSER 0x10000000
#endif

static volatile unsigned char g_sink = 0;
static volatile sig_atomic_t g_got_term = 0;

static void on_term(int sig) {
    (void)sig;
    g_got_term = 1;
}

static uint64_t monotonic_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void sleep_ms(long ms) {
    struct timespec req;
    req.tv_sec = ms / 1000L;
    req.tv_nsec = (ms % 1000L) * 1000000L;
    while (nanosleep(&req, &req) < 0 && errno == EINTR) {
    }
}

static int cmd_mem_alloc(int mb) {
    if (mb <= 0 || mb > 4096) {
        fprintf(stderr, "invalid mb: %d\n", mb);
        return 2;
    }
    unsigned char** chunks = calloc((size_t)mb, sizeof(unsigned char*));
    if (!chunks) {
        perror("calloc");
        return 3;
    }
    const size_t one_mb = 1024U * 1024U;
    for (int i = 0; i < mb; ++i) {
        unsigned char* p = malloc(one_mb);
        if (!p) {
            perror("malloc");
            for (int j = 0; j < i; ++j) {
                free(chunks[j]);
            }
            free(chunks);
            return 4;
        }
        memset(p, (i + 1) & 0xFF, one_mb);
        for (size_t off = 0; off < one_mb; off += 4096U) {
            p[off] = (unsigned char)((i + off) & 0xFFU);
            g_sink ^= p[off];
        }
        chunks[i] = p;
    }
    sleep_ms(120L);
    for (int i = 0; i < mb; ++i) {
        g_sink ^= chunks[i][0];
        free(chunks[i]);
    }
    free(chunks);
    printf("ALLOC_OK=%d sink=%u\n", mb, (unsigned)g_sink);
    return 0;
}

static unsigned char burn_for_ms(long ms) {
    const uint64_t end_ns = monotonic_ns() + (uint64_t)ms * 1000000ULL;
    uint64_t x = 1;
    while (monotonic_ns() < end_ns) {
        for (int k = 0; k < 4096; ++k) {
            x = x * 6364136223846793005ULL + 1442695040888963407ULL;
        }
    }
    return (unsigned char)(x & 0xFFU);
}

static void* burn_thread(void* arg) {
    long ms = (long)(intptr_t)arg;
    return (void*)(uintptr_t)burn_for_ms(ms);
}

static int cmd_cpu_burn(long ms) {
    if (ms <= 0) {
        return 2;
    }
    g_sink ^= burn_for_ms(ms);
    printf("BURN_DONE=%ld\n", ms);
    return 0;
}

static int cmd_cpu_burn_mt(int threads, long ms) {
    if (threads <= 0 || threads > 64 || ms <= 0) {
        return 2;
    }
    pthread_t tids[64];
    int created = 0;
    int create_err = 0;
    for (int i = 0; i < threads; ++i) {
        create_err = pthread_create(&tids[i], NULL, burn_thread, (void*)(intptr_t)ms);
        if (create_err != 0) {
            fprintf(stderr, "pthread_create: %s\n", strerror(create_err));
            break;
        }
        ++created;
    }
    for (int i = 0; i < created; ++i) {
        void* ret = NULL;
        pthread_join(tids[i], &ret);
        g_sink ^= (unsigned char)((uintptr_t)ret & 0xFFU);
    }
    if (create_err != 0) {
        return 3;
    }
    printf("BURN_MT_DONE=%d:%ld\n", threads, ms);
    return 0;
}

static int cmd_fork_bomb(int attempts, long child_sleep_ms) {
    if (attempts <= 0 || attempts > 2048 || child_sleep_ms <= 0) {
        return 2;
    }
    pid_t* pids = calloc((size_t)attempts, sizeof(pid_t));
    if (!pids) {
        perror("calloc");
        return 3;
    }
    int spawned = 0;
    int failed_eagain = 0;
    for (int i = 0; i < attempts; ++i) {
        pid_t pid = fork();
        if (pid == 0) {
            sleep_ms(child_sleep_ms);
            _exit(0);
        }
        if (pid > 0) {
            pids[spawned++] = pid;
        } else if (errno == EAGAIN || errno == ENOMEM) {
            ++failed_eagain;
        } else {
            perror("fork");
            break;
        }
    }
    for (int i = 0; i < spawned; ++i) {
        int status = 0;
        while (waitpid(pids[i], &status, 0) < 0 && errno == EINTR) {
        }
    }
    free(pids);
    printf("SPAWNED=%d FAILED_EAGAIN=%d\n", spawned, failed_eagain);
    return 0;
}

static int cmd_fd_check(void) {
    DIR* dir = opendir("/proc/self/fd");
    if (!dir) {
        perror("opendir(/proc/self/fd)");
        return 2;
    }
    int dir_fd = dirfd(dir);
    int extra = 0;
    struct dirent* ent;
    while ((ent = readdir(dir)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        char* endp = NULL;
        errno = 0;
        long fd = strtol(ent->d_name, &endp, 10);
        if (errno != 0 || endp == ent->d_name || *endp != '\0') {
            continue;
        }
        if (fd >= 3 && (int)fd != dir_fd) {
            ++extra;
        }
    }
    closedir(dir);
    printf("EXTRA_FDS=%d\n", extra);
    return extra == 0 ? 0 : 1;
}

static key_t parse_shm_key(const char* text, key_t fallback) {
    if (!text || *text == '\0') {
        return fallback;
    }
    char* endp = NULL;
    errno = 0;
    unsigned long val = strtoul(text, &endp, 0);
    if (errno != 0 || endp == text || *endp != '\0' || val == 0 || val > (unsigned long)INT32_MAX) {
        return fallback;
    }
    return (key_t)val;
}

static int cmd_ipc_host_create(key_t k_host) {
    int existing = shmget(k_host, 4096, 0);
    if (existing >= 0) {
        shmctl(existing, IPC_RMID, NULL);
    }
    int id = shmget(k_host, 4096, IPC_CREAT | IPC_EXCL | 0600);
    if (id < 0) {
        perror("shmget(host create)");
        return 2;
    }
    printf("HOST_SHM_ID=%d\n", id);
    return 0;
}

static int cmd_ipc_check(key_t k_host, key_t k_cont) {
    errno = 0;
    int host_id = shmget(k_host, 4096, 0);
    if (host_id >= 0 || errno != ENOENT) {
        fprintf(stderr, "host SHM leaked into container: id=%d errno=%d\n", host_id, errno);
        return 2;
    }
    int cont_id = shmget(k_cont, 4096, IPC_CREAT | IPC_EXCL | 0600);
    if (cont_id < 0) {
        perror("shmget(container create)");
        return 3;
    }
    printf("IPC_ISOLATED_OK cont_id=%d\n", cont_id);
    return 0;
}

static int cmd_ipc_host_verify_clean(key_t k_host, key_t k_cont) {
    int host_id = shmget(k_host, 4096, 0);
    if (host_id >= 0) {
        shmctl(host_id, IPC_RMID, NULL);
    }
    errno = 0;
    int leaked = shmget(k_cont, 4096, 0);
    if (leaked >= 0 || errno != ENOENT) {
        if (leaked >= 0) {
            shmctl(leaked, IPC_RMID, NULL);
        }
        fprintf(stderr, "container SHM leaked to host: id=%d errno=%d\n", leaked, errno);
        return 2;
    }
    printf("HOST_IPC_CLEAN_OK\n");
    return 0;
}

static int cmd_catch_term(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_term;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGTERM, &sa, NULL) < 0) {
        perror("sigaction");
        return 2;
    }
    printf("READY\n");
    fflush(stdout);
    for (int i = 0; i < 500; ++i) {
        if (g_got_term) {
            return 42;
        }
        struct timespec req = {0, 10000000L};
        (void)nanosleep(&req, NULL);
    }
    return 99;
}

static int cmd_ignore_term(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_IGN;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGTERM, &sa, NULL) < 0) {
        perror("sigaction");
        return 2;
    }
    printf("READY\n");
    fflush(stdout);
    sleep_ms(5000L);
    return 99;
}

static int cmd_sec_check(void) {
    errno = 0;
    if (sethostname("pwned", 5) == 0 || errno != EPERM) {
        fprintf(stderr, "unexpected sethostname result errno=%d\n", errno);
        return 2;
    }
    errno = 0;
    if (mount("tmpfs", "/tmp", "tmpfs", 0, NULL) == 0 || errno != EPERM) {
        fprintf(stderr, "unexpected mount result errno=%d\n", errno);
        return 3;
    }
    errno = 0;
    if (mknod("/dev/evil_node", S_IFCHR | 0666, makedev(1U, 3U)) == 0 || errno != EPERM) {
        fprintf(stderr, "unexpected mknod result errno=%d\n", errno);
        return 4;
    }
    if (prctl(PR_GET_NO_NEW_PRIVS, 0L, 0L, 0L, 0L) != 1) {
        fprintf(stderr, "expected PR_GET_NO_NEW_PRIVS == 1\n");
        return 5;
    }
    errno = 0;
    if (prctl(PR_SET_NO_NEW_PRIVS, 0L, 0L, 0L, 0L) == 0 || errno != EINVAL) {
        fprintf(stderr, "expected PR_SET_NO_NEW_PRIVS(0) to fail with EINVAL, got errno=%d\n", errno);
        return 6;
    }
    int full_fd = open("/dev/full", O_WRONLY);
    if (full_fd < 0) {
        perror("open(/dev/full)");
        return 7;
    }
    errno = 0;
    const char byte = 'x';
    ssize_t wr = write(full_fd, &byte, 1);
    int saved_err = errno;
    close(full_fd);
    if (wr >= 0 || saved_err != ENOSPC) {
        fprintf(stderr, "expected /dev/full ENOSPC, got wr=%zd errno=%d\n", wr, saved_err);
        return 8;
    }
    printf("SEC_OK\n");
    return 0;
}

static int cmd_seccomp_check(void) {
#ifdef SYS_keyctl
    errno = 0;
    if (syscall(SYS_keyctl, 0L, 0L, 0L, 0L, 0L) == 0 || errno != EPERM) {
        fprintf(stderr, "unexpected keyctl result errno=%d\n", errno);
        return 2;
    }
#endif
    errno = 0;
    if (unshare(CLONE_NEWUTS) == 0 || errno != EPERM) {
        fprintf(stderr, "unexpected unshare result errno=%d\n", errno);
        return 3;
    }
    errno = 0;
    if (mount("tmpfs", "/tmp", "tmpfs", 0, NULL) == 0 || errno != EPERM) {
        fprintf(stderr, "unexpected mount result errno=%d\n", errno);
        return 4;
    }
    errno = 0;
    if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) == 0 || errno != EPERM) {
        fprintf(stderr, "unexpected ptrace result errno=%d\n", errno);
        return 5;
    }
#ifdef SYS_clone
    errno = 0;
    long clone_rc = syscall(SYS_clone, (unsigned long)(CLONE_NEWUSER | SIGCHLD), 0UL, 0UL, 0UL, 0UL);
    if (clone_rc == 0) {
        _exit(99);
    }
    if (clone_rc > 0) {
        int st = 0;
        while (waitpid((pid_t)clone_rc, &st, 0) < 0 && errno == EINTR) {
        }
        fprintf(stderr, "unexpected clone(CLONE_NEWUSER) success\n");
        return 6;
    }
    if (errno != EPERM) {
        fprintf(stderr, "unexpected clone(CLONE_NEWUSER) errno=%d\n", errno);
        return 6;
    }
#endif
#ifdef SYS_clone3
    errno = 0;
    if (syscall(SYS_clone3, NULL, 0UL) == 0 || errno != ENOSYS) {
        fprintf(stderr, "unexpected clone3 result errno=%d\n", errno);
        return 7;
    }
#endif
#ifdef SYS_io_uring_setup
    errno = 0;
    if (syscall(SYS_io_uring_setup, 1U, NULL) == 0 || errno != EPERM) {
        fprintf(stderr, "unexpected io_uring_setup result errno=%d\n", errno);
        return 8;
    }
#endif
    printf("SECCOMP_OK\n");
    return 0;
}

static int cmd_rlimit_check(long expected_nofile) {
    if (expected_nofile < 8 || expected_nofile > 4096) {
        fprintf(stderr, "invalid expected_nofile: %ld\n", expected_nofile);
        return 2;
    }
    struct rlimit rl_nofile;
    if (getrlimit(RLIMIT_NOFILE, &rl_nofile) < 0) {
        perror("getrlimit(RLIMIT_NOFILE)");
        return 3;
    }
    if (rl_nofile.rlim_cur != (rlim_t)expected_nofile) {
        fprintf(stderr, "unexpected RLIMIT_NOFILE soft=%llu expected=%ld\n",
                (unsigned long long)rl_nofile.rlim_cur, expected_nofile);
        return 4;
    }
    struct rlimit rl_core;
    if (getrlimit(RLIMIT_CORE, &rl_core) < 0) {
        perror("getrlimit(RLIMIT_CORE)");
        return 5;
    }
    if (rl_core.rlim_cur != 0 || rl_core.rlim_max != 0) {
        fprintf(stderr, "unexpected RLIMIT_CORE soft=%llu hard=%llu\n",
                (unsigned long long)rl_core.rlim_cur, (unsigned long long)rl_core.rlim_max);
        return 6;
    }

    int max_try = (int)expected_nofile + 16;
    int* fds = calloc((size_t)max_try, sizeof(int));
    if (!fds) {
        perror("calloc");
        return 7;
    }
    int opened = 0;
    int hit_emfile = 0;
    for (int i = 0; i < max_try; ++i) {
        errno = 0;
        int fd = open("/dev/null", O_RDONLY);
        if (fd < 0) {
            if (errno == EMFILE) {
                hit_emfile = 1;
            }
            break;
        }
        fds[opened++] = fd;
    }
    for (int i = 0; i < opened; ++i) {
        close(fds[i]);
    }
    free(fds);

    if (!hit_emfile || opened > (int)expected_nofile) {
        fprintf(stderr, "expected EMFILE within %ld, opened=%d hit_emfile=%d\n",
                expected_nofile, opened, hit_emfile);
        return 8;
    }
    printf("RLIMIT_OK opened=%d\n", opened);
    return 0;
}

static int cmd_net_loopback(void) {
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) {
        perror("socket(srv)");
        return 2;
    }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(srv, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        perror("bind(127.0.0.1:0)");
        close(srv);
        return 3;
    }
    if (listen(srv, 4) < 0) {
        perror("listen");
        close(srv);
        return 4;
    }
    socklen_t alen = sizeof(addr);
    if (getsockname(srv, (struct sockaddr*)&addr, &alen) < 0) {
        perror("getsockname");
        close(srv);
        return 5;
    }
    int cli = socket(AF_INET, SOCK_STREAM, 0);
    if (cli < 0) {
        perror("socket(cli)");
        close(srv);
        return 6;
    }
    if (connect(cli, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        perror("connect(127.0.0.1)");
        close(cli);
        close(srv);
        return 7;
    }
    int acc = accept(srv, NULL, NULL);
    if (acc < 0) {
        perror("accept");
        close(cli);
        close(srv);
        return 8;
    }
    const char payload[4] = {'P', 'I', 'N', 'G'};
    if (send(cli, payload, sizeof(payload), 0) != (ssize_t)sizeof(payload)) {
        perror("send");
        close(acc);
        close(cli);
        close(srv);
        return 9;
    }
    char buf[4];
    ssize_t n = recv(acc, buf, sizeof(buf), 0);
    close(acc);
    close(cli);
    close(srv);
    if (n != (ssize_t)sizeof(payload) || memcmp(buf, payload, sizeof(payload)) != 0) {
        fprintf(stderr, "loopback echo mismatch n=%zd\n", n);
        return 10;
    }
    printf("NET_LOOPBACK_OK port=%u\n", (unsigned)ntohs(addr.sin_port));
    return 0;
}

static int cmd_net_listen(int port, const char* ready_file) {
    if (port < 0 || port > 65535) {
        return 2;
    }
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_term;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, NULL);

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) {
        perror("socket");
        return 3;
    }
    int yes = 1;
    (void)setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);
    if (bind(srv, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(srv);
        return 4;
    }
    if (listen(srv, 4) < 0) {
        perror("listen");
        close(srv);
        return 5;
    }
    struct sockaddr_in bound_addr;
    socklen_t bound_len = sizeof(bound_addr);
    if (getsockname(srv, (struct sockaddr*)&bound_addr, &bound_len) < 0) {
        perror("getsockname");
        close(srv);
        return 6;
    }
    const unsigned actual_port = (unsigned)ntohs(bound_addr.sin_port);

    const size_t ready_len = strlen(ready_file);
    char* tmp_path = malloc(ready_len + 5U);
    if (!tmp_path) {
        perror("malloc");
        close(srv);
        return 7;
    }
    memcpy(tmp_path, ready_file, ready_len);
    memcpy(tmp_path + ready_len, ".tmp", 5U);

    FILE* f = fopen(tmp_path, "w");
    if (!f) {
        perror("fopen");
        free(tmp_path);
        close(srv);
        return 8;
    }
    int wr_ok = (fprintf(f, "READY %u\n", actual_port) > 0);
    if (fclose(f) != 0 || !wr_ok || rename(tmp_path, ready_file) < 0) {
        perror("ready_file");
        (void)unlink(tmp_path);
        free(tmp_path);
        close(srv);
        return 9;
    }
    free(tmp_path);
    for (int i = 0; i < 1000 && !g_got_term; ++i) {
        sleep_ms(10L);
    }
    close(srv);
    return 0;
}

static int cmd_net_try_bind(int port) {
    if (port <= 0 || port > 65535) {
        return 2;
    }
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) {
        perror("socket");
        return 3;
    }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);
    errno = 0;
    if (bind(srv, (struct sockaddr*)&addr, sizeof(addr)) == 0) {
        close(srv);
        printf("BIND_OK\n");
        return 0;
    }
    int err = errno;
    close(srv);
    if (err == EADDRINUSE) {
        printf("BIND_EADDRINUSE\n");
        return 4;
    }
    fprintf(stderr, "bind unexpected errno=%d\n", err);
    return 5;
}

static int cmd_prio_check(void) {
    errno = 0;
    if (getpriority(PRIO_PROCESS, 0) == -1 && errno == EACCES) {
        printf("PRIO_EACCES\n");
        return 0;
    }
    fprintf(stderr, "expected getpriority EACCES, got errno=%d\n", errno);
    return 2;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: stress_worker <cmd> [args...]\n");
        return 2;
    }
    const char* cmd = argv[1];
    if (strcmp(cmd, "mem-alloc") == 0 && argc >= 3) {
        return cmd_mem_alloc(atoi(argv[2]));
    }
    if (strcmp(cmd, "cpu-burn") == 0 && argc >= 3) {
        return cmd_cpu_burn(atol(argv[2]));
    }
    if (strcmp(cmd, "cpu-burn-mt") == 0 && argc >= 4) {
        return cmd_cpu_burn_mt(atoi(argv[2]), atol(argv[3]));
    }
    if (strcmp(cmd, "fork-bomb") == 0 && argc >= 4) {
        return cmd_fork_bomb(atoi(argv[2]), atol(argv[3]));
    }
    if (strcmp(cmd, "fd-check") == 0) {
        return cmd_fd_check();
    }
    if (strcmp(cmd, "ipc-host-create") == 0) {
        key_t k_host = parse_shm_key(argc >= 3 ? argv[2] : NULL, (key_t)0x43415442);
        return cmd_ipc_host_create(k_host);
    }
    if (strcmp(cmd, "ipc-check") == 0) {
        key_t k_host = parse_shm_key(argc >= 3 ? argv[2] : NULL, (key_t)0x43415442);
        key_t k_cont = parse_shm_key(argc >= 4 ? argv[3] : NULL, (key_t)0x43415443);
        return cmd_ipc_check(k_host, k_cont);
    }
    if (strcmp(cmd, "ipc-host-verify-clean") == 0) {
        key_t k_host = parse_shm_key(argc >= 3 ? argv[2] : NULL, (key_t)0x43415442);
        key_t k_cont = parse_shm_key(argc >= 4 ? argv[3] : NULL, (key_t)0x43415443);
        return cmd_ipc_host_verify_clean(k_host, k_cont);
    }
    if (strcmp(cmd, "catch-term") == 0) {
        return cmd_catch_term();
    }
    if (strcmp(cmd, "ignore-term") == 0) {
        return cmd_ignore_term();
    }
    if (strcmp(cmd, "sec-check") == 0) {
        return cmd_sec_check();
    }
    if (strcmp(cmd, "seccomp-check") == 0) {
        return cmd_seccomp_check();
    }
    if (strcmp(cmd, "rlimit-check") == 0 && argc >= 3) {
        return cmd_rlimit_check(atol(argv[2]));
    }
    if (strcmp(cmd, "net-loopback") == 0) {
        return cmd_net_loopback();
    }
    if (strcmp(cmd, "net-listen") == 0 && argc >= 4) {
        return cmd_net_listen(atoi(argv[2]), argv[3]);
    }
    if (strcmp(cmd, "net-try-bind") == 0 && argc >= 3) {
        return cmd_net_try_bind(atoi(argv[2]));
    }
    if (strcmp(cmd, "prio-check") == 0) {
        return cmd_prio_check();
    }
    fprintf(stderr, "unknown command: %s\n", cmd);
    return 2;
}
