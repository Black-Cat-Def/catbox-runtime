#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/shm.h>
#include <sys/stat.h>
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
    fprintf(stderr, "unknown command: %s\n", cmd);
    return 2;
}
