#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "isolation.hpp"
#include "capabilities.hpp"
#include "cgroup.hpp"
#include "cli.hpp"
#include "oci.hpp"
#include "seccomp.hpp"
#include "sync.hpp"

#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <iostream>
#include <limits>
#include <memory>
#include <net/if.h>
#include <optional>
#include <sched.h>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <vector>

#ifndef SYS_pivot_root
#if defined(__NR_pivot_root)
#define SYS_pivot_root __NR_pivot_root
#else
#error "SYS_pivot_root is not defined for this target architecture"
#endif
#endif

#ifndef CLOSE_RANGE_CLOEXEC
#define CLOSE_RANGE_CLOEXEC (1U << 2)
#endif

#ifndef PR_SET_NO_NEW_PRIVS
#define PR_SET_NO_NEW_PRIVS 38
#endif

#ifndef MS_STRICTATIME
#define MS_STRICTATIME (1UL << 24)
#endif

#ifndef AT_RECURSIVE
#define AT_RECURSIVE 0x8000
#endif

#ifndef MOUNT_ATTR_RDONLY
#define MOUNT_ATTR_RDONLY 0x00000001ULL
#endif

namespace catbox {

namespace {

constexpr std::size_t DEFAULT_STACK_SIZE = 256U * 1024U;

constexpr DeviceNodeSpec kDefaultDevNodes[] = {
    {"null", 1U, 3U, 0666U},
    {"zero", 1U, 5U, 0666U},
    {"full", 1U, 7U, 0666U},
    {"random", 1U, 8U, 0666U},
    {"urandom", 1U, 9U, 0666U},
    {"tty", 5U, 0U, 0666U},
};

struct CFreeDeleter {
    void operator()(char* ptr) const noexcept {
        std::free(ptr);
    }
};

class ScopedUmask {
public:
    explicit ScopedUmask(mode_t mask) noexcept : previous_(::umask(mask)) {}
    ~ScopedUmask() {
        ::umask(previous_);
    }

    ScopedUmask(const ScopedUmask&) = delete;
    ScopedUmask& operator=(const ScopedUmask&) = delete;

private:
    mode_t previous_;
};

volatile sig_atomic_t g_child_pid = -1;
volatile sig_atomic_t g_term_signals = 0;
std::atomic<bool> g_spawn_active{false};

class ScopedSpawnLock {
public:
    ScopedSpawnLock() {
        if (g_spawn_active.exchange(true, std::memory_order_acq_rel)) {
            throw std::runtime_error(
                "повторный или параллельный вызов spawn_container_process() в одном процессе не поддерживается"
            );
        }
    }
    ~ScopedSpawnLock() {
        g_spawn_active.store(false, std::memory_order_release);
    }

    ScopedSpawnLock(const ScopedSpawnLock&) = delete;
    ScopedSpawnLock& operator=(const ScopedSpawnLock&) = delete;
};

extern "C" {
static void forward_signal_handler(int sig) {
    const int saved_errno = errno;
    const pid_t pid = static_cast<pid_t>(g_child_pid);
    if (pid > 0) {
        int signal_to_send = sig;
        if (sig == SIGTERM) {
            const sig_atomic_t next_count = g_term_signals + 1;
            g_term_signals = next_count;
            if (next_count >= 2) {
                signal_to_send = SIGKILL;
            }
        }
        ::kill(pid, signal_to_send);
    }
    errno = saved_errno;
}
}

class ScopedFd {
public:
    explicit ScopedFd(int fd) noexcept : fd_(fd) {}
    ~ScopedFd() {
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
    }

    ScopedFd(const ScopedFd&) = delete;
    ScopedFd& operator=(const ScopedFd&) = delete;

    int get() const noexcept {
        return fd_;
    }

private:
    int fd_ = -1;
};

struct ChildContext {
    const ContainerConfig& config;
    SyncPipe& ready_pipe;
    SyncPipe& sync_pipe;
    sigset_t initial_sigmask{};
    const std::vector<SeccompFilterInstruction>* compiled_seccomp = nullptr;
    std::string_view seccomp_default_action;
};

std::size_t get_page_size() noexcept {
    static const std::size_t cached = []() noexcept {
        const long page_size = ::sysconf(_SC_PAGESIZE);
        if (page_size <= 0) {
            return std::size_t{4096};
        }
        return static_cast<std::size_t>(page_size);
    }();
    return cached;
}

class MmapStack {
public:
    explicit MmapStack(std::size_t usable_size)
        : page_size_(get_page_size()),
          total_size_(page_size_ + usable_size) {
        mapping_ = ::mmap(
            nullptr,
            total_size_,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK,
            -1,
            0
        );
        if (mapping_ == MAP_FAILED) {
            mapping_ = nullptr;
            throw std::runtime_error(
                "mmap() для стека дочернего процесса: " + std::string(std::strerror(errno))
            );
        }

        if (::mprotect(mapping_, page_size_, PROT_NONE) < 0) {
            const int saved_errno = errno;
            ::munmap(mapping_, total_size_);
            mapping_ = nullptr;
            throw std::runtime_error(
                "mprotect(PROT_NONE) для защитной страницы стека: " + std::string(std::strerror(saved_errno))
            );
        }
    }

    ~MmapStack() {
        if (mapping_ != nullptr) {
            ::munmap(mapping_, total_size_);
            mapping_ = nullptr;
        }
    }

    MmapStack(const MmapStack&) = delete;
    MmapStack& operator=(const MmapStack&) = delete;

    void* top() const noexcept {
        return static_cast<char*>(mapping_) + total_size_;
    }

private:
    std::size_t page_size_ = 0;
    std::size_t total_size_ = 0;
    void* mapping_ = nullptr;
};

class ScopedChildProcess {
public:
    explicit ScopedChildProcess(pid_t pid) noexcept : pid_(pid), active_(pid > 0) {}

    ~ScopedChildProcess() {
        if (active_ && pid_ > 0) {
            ::kill(pid_, SIGKILL);
            int status = 0;
            while (::waitpid(pid_, &status, 0) < 0 && errno == EINTR) {
            }
            g_child_pid = -1;
            active_ = false;
        }
    }

    ScopedChildProcess(const ScopedChildProcess&) = delete;
    ScopedChildProcess& operator=(const ScopedChildProcess&) = delete;

    int wait(std::optional<int>* term_signal_out = nullptr) {
        if (term_signal_out != nullptr) {
            *term_signal_out = std::nullopt;
        }
        if (!active_) {
            throw std::runtime_error("повторный вызов waitpid() для уже завершённого процесса");
        }

        int status = 0;
        while (::waitpid(pid_, &status, 0) < 0) {
            if (errno == EINTR) {
                continue;
            }
            const int saved_errno = errno;
            throw std::runtime_error(
                "waitpid(): " + std::string(std::strerror(saved_errno))
            );
        }

        g_child_pid = -1;
        active_ = false;

        if (WIFEXITED(status)) {
            return WEXITSTATUS(status);
        }
        if (WIFSIGNALED(status)) {
            if (term_signal_out != nullptr) {
                *term_signal_out = WTERMSIG(status);
            }
            return 128 + WTERMSIG(status);
        }
        return 1;
    }

private:
    pid_t pid_ = -1;
    bool active_ = false;
};

class ScopedSignalMask {
public:
    ScopedSignalMask() {
        sigset_t block_set;
        ::sigemptyset(&block_set);
        ::sigaddset(&block_set, SIGTERM);
        ::sigaddset(&block_set, SIGHUP);
        ::sigaddset(&block_set, SIGINT);
        ::sigaddset(&block_set, SIGQUIT);
        if (::sigprocmask(SIG_BLOCK, &block_set, &old_mask_) < 0) {
            throw std::runtime_error(
                "sigprocmask(SIG_BLOCK): " + std::string(std::strerror(errno))
            );
        }
        active_ = true;
    }

    ~ScopedSignalMask() {
        restore();
    }

    const sigset_t& old_mask() const noexcept {
        return old_mask_;
    }

    void restore() noexcept {
        if (active_) {
            ::sigprocmask(SIG_SETMASK, &old_mask_, nullptr);
            active_ = false;
        }
    }

    ScopedSignalMask(const ScopedSignalMask&) = delete;
    ScopedSignalMask& operator=(const ScopedSignalMask&) = delete;

private:
    sigset_t old_mask_{};
    bool active_ = false;
};

class ScopedParentSignals {
public:
    ScopedParentSignals(pid_t child_pid, bool new_session) {
        g_child_pid = static_cast<sig_atomic_t>(child_pid);
        g_term_signals = 0;

        const bool interactive_same_session = (::isatty(STDIN_FILENO) != 0) && !new_session;

        install(SIGPIPE, SIG_IGN);
        install(SIGTERM, forward_signal_handler);
        install(SIGHUP, forward_signal_handler);
        install(SIGINT, interactive_same_session ? SIG_IGN : forward_signal_handler);
        install(SIGQUIT, interactive_same_session ? SIG_IGN : forward_signal_handler);
    }

    ~ScopedParentSignals() {
        restore();
    }

    void restore() noexcept {
        g_child_pid = -1;
        g_term_signals = 0;
        for (std::size_t i = count_; i > 0; --i) {
            const SavedSignal& entry = entries_[i - 1];
            ::sigaction(entry.sig, &entry.old_act, nullptr);
        }
        count_ = 0;
    }

    ScopedParentSignals(const ScopedParentSignals&) = delete;
    ScopedParentSignals& operator=(const ScopedParentSignals&) = delete;

private:
    struct SavedSignal {
        int sig = 0;
        struct sigaction old_act{};
    };

    void install(int sig, void (*handler)(int)) {
        struct sigaction new_act{};
        new_act.sa_handler = handler;
        ::sigemptyset(&new_act.sa_mask);
        new_act.sa_flags = SA_RESTART;

        struct sigaction old_act{};
        if (::sigaction(sig, &new_act, &old_act) < 0) {
            const int saved_errno = errno;
            restore();
            throw std::runtime_error(
                "sigaction(): " + std::string(std::strerror(saved_errno))
            );
        }

        entries_[count_++] = SavedSignal{sig, old_act};
    }

    SavedSignal entries_[5]{};
    std::size_t count_ = 0;
};

void setup_uts_namespace(const std::string& hostname) {
    if (hostname.empty()) {
        throw std::runtime_error("имя хоста UTS-пространства имён не может быть пустым");
    }

    if (::sethostname(hostname.data(), hostname.size()) < 0) {
        throw std::runtime_error(
            "sethostname(\"" + hostname + "\"): " + std::string(std::strerror(errno))
        );
    }
}

void setup_loopback_interface(bool verbose) {
    int raw_fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (raw_fd < 0 && errno == EAFNOSUPPORT) {
        raw_fd = ::socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    }
    if (raw_fd < 0) {
        throw std::runtime_error(
            "socket(AF_INET, SOCK_DGRAM) для настройки lo: " + std::string(std::strerror(errno))
        );
    }
    ScopedFd sock_fd(raw_fd);

    struct ifreq ifr{};
    std::memcpy(ifr.ifr_name, "lo", 3U);

    if (::ioctl(sock_fd.get(), SIOCGIFFLAGS, &ifr) < 0) {
        throw std::runtime_error(
            "ioctl(SIOCGIFFLAGS, \"lo\"): " + std::string(std::strerror(errno))
        );
    }

    const unsigned int updated_flags =
        static_cast<unsigned int>(static_cast<unsigned short>(ifr.ifr_flags)) |
        static_cast<unsigned int>(IFF_UP);
    ifr.ifr_flags = static_cast<short>(updated_flags);

    if (::ioctl(sock_fd.get(), SIOCSIFFLAGS, &ifr) < 0) {
        throw std::runtime_error(
            "ioctl(SIOCSIFFLAGS, \"lo\", IFF_UP): " + std::string(std::strerror(errno))
        );
    }

    if (verbose) {
        std::cerr << "catbox [info]: активирован интерфейс обратной петли lo в изолированном CLONE_NEWNET\n";
    }
}

void ensure_safe_mountpoint_dir(const char* dir_path, mode_t create_mode = 0755U) {
    struct stat st{};
    if (::lstat(dir_path, &st) == 0) {
        if (S_ISLNK(st.st_mode)) {
            throw std::runtime_error(
                std::string("точка монтирования '") + dir_path + "' не может быть символической ссылкой"
            );
        }
        if (!S_ISDIR(st.st_mode)) {
            throw std::runtime_error(
                std::string("точка монтирования '") + dir_path + "' не является каталогом"
            );
        }
        return;
    }

    if (errno != ENOENT) {
        throw std::runtime_error(
            std::string("lstat(\"") + dir_path + "\"): " + std::strerror(errno)
        );
    }

    if (::mkdir(dir_path, create_mode) < 0 && errno != EEXIST) {
        throw std::runtime_error(
            std::string("mkdir(\"") + dir_path + "\"): " + std::strerror(errno)
        );
    }
}

unsigned long statvfs_preserved_mount_flags(const char* path) noexcept {
    unsigned long preserved_flags = 0;
    struct statvfs vfs_stat{};
    if (::statvfs(path, &vfs_stat) == 0) {
        if ((vfs_stat.f_flag & static_cast<unsigned long>(ST_NOSUID)) != 0) {
            preserved_flags |= static_cast<unsigned long>(MS_NOSUID);
        }
#ifdef ST_NODEV
        if ((vfs_stat.f_flag & static_cast<unsigned long>(ST_NODEV)) != 0) {
            preserved_flags |= static_cast<unsigned long>(MS_NODEV);
        }
#endif
#ifdef ST_NOEXEC
        if ((vfs_stat.f_flag & static_cast<unsigned long>(ST_NOEXEC)) != 0) {
            preserved_flags |= static_cast<unsigned long>(MS_NOEXEC);
        }
#endif
#ifdef ST_NOATIME
        if ((vfs_stat.f_flag & static_cast<unsigned long>(ST_NOATIME)) != 0) {
            preserved_flags |= static_cast<unsigned long>(MS_NOATIME);
        }
#endif
#ifdef ST_NODIRATIME
        if ((vfs_stat.f_flag & static_cast<unsigned long>(ST_NODIRATIME)) != 0) {
            preserved_flags |= static_cast<unsigned long>(MS_NODIRATIME);
        }
#endif
#ifdef ST_RELATIME
        if ((vfs_stat.f_flag & static_cast<unsigned long>(ST_RELATIME)) != 0) {
            preserved_flags |= static_cast<unsigned long>(MS_RELATIME);
        }
#endif
    }
    return preserved_flags;
}

bool check_safe_container_path(const std::string& path, struct stat& st_out) {
    if (!is_valid_container_abs_path(path)) {
        throw std::runtime_error("недопустимый путь внутри контейнера: '" + path + "'");
    }

    std::size_t pos = 0U;
    std::string prefix;
    prefix.reserve(path.size());
    struct stat cur_st{};
    bool checked_any = false;

    while (pos < path.size()) {
        while (pos < path.size() && path[pos] == '/') {
            ++pos;
        }
        if (pos >= path.size()) {
            break;
        }
        const std::size_t start = pos;
        while (pos < path.size() && path[pos] != '/') {
            ++pos;
        }
        prefix.push_back('/');
        prefix.append(path, start, pos - start);

        if (::lstat(prefix.c_str(), &cur_st) < 0) {
            if (errno == ENOENT || errno == ENOTDIR) {
                return false;
            }
            throw std::runtime_error(
                "lstat(\"" + prefix + "\"): " + std::string(std::strerror(errno))
            );
        }
        if (S_ISLNK(cur_st.st_mode)) {
            throw std::runtime_error(
                "путь '" + path + "' содержит символическую ссылку '" + prefix + "'"
            );
        }

        std::size_t rest = pos;
        while (rest < path.size() && path[rest] == '/') {
            ++rest;
        }
        if (rest < path.size() && !S_ISDIR(cur_st.st_mode)) {
            return false;
        }
        checked_any = true;
    }

    if (!checked_any) {
        if (::lstat("/", &cur_st) < 0) {
            throw std::runtime_error(
                "lstat(\"/\"): " + std::string(std::strerror(errno))
            );
        }
    }
    st_out = cur_st;
    return true;
}

void setup_dev_filesystem(bool mount_dev_shm, std::uint64_t shm_size_bytes, bool verbose) {
    ensure_safe_mountpoint_dir("/dev");

    const unsigned long dev_flags =
        static_cast<unsigned long>(MS_NOSUID) |
        static_cast<unsigned long>(MS_NOEXEC) |
        static_cast<unsigned long>(MS_STRICTATIME);
    if (::mount("tmpfs", "/dev", "tmpfs", dev_flags, "mode=755,size=65536k") < 0) {
        throw std::runtime_error(
            "mount(\"tmpfs\", \"/dev\", \"tmpfs\"): " + std::string(std::strerror(errno))
        );
    }

    {
        ScopedUmask zero_umask(0);
        for (const DeviceNodeSpec& node : kDefaultDevNodes) {
            char node_path[32];
            const int written = std::snprintf(node_path, sizeof(node_path), "/dev/%s", node.name);
            if (written <= 0 || static_cast<std::size_t>(written) >= sizeof(node_path)) {
                throw std::runtime_error(
                    std::string("слишком длинное имя узла устройства '/dev/") + node.name + "'"
                );
            }
            const mode_t node_mode = static_cast<mode_t>(S_IFCHR) | static_cast<mode_t>(node.mode);
            const dev_t dev_num = makedev(node.major, node.minor);
            if (::mknod(node_path, node_mode, dev_num) < 0) {
                throw std::runtime_error(
                    std::string("mknod(\"") + node_path + "\"): " + std::strerror(errno)
                );
            }
        }
    }

    const struct {
        const char* link_path;
        const char* target;
    } dev_symlinks[] = {
        {"/dev/fd", "/proc/self/fd"},
        {"/dev/stdin", "/proc/self/fd/0"},
        {"/dev/stdout", "/proc/self/fd/1"},
        {"/dev/stderr", "/proc/self/fd/2"},
    };

    for (const auto& item : dev_symlinks) {
        if (::symlink(item.target, item.link_path) < 0) {
            throw std::runtime_error(
                std::string("symlink(\"") + item.target + "\", \"" + item.link_path + "\"): " +
                std::strerror(errno)
            );
        }
    }

    if (verbose) {
        std::cerr << "catbox [info]: смонтирован изолированный /dev (tmpfs) с узлами null, zero, full, random, urandom, tty\n";
    }

    if (mount_dev_shm) {
        {
            ScopedUmask zero_umask(0);
            ensure_safe_mountpoint_dir("/dev/shm", 01777U);
        }
        const unsigned long shm_flags =
            static_cast<unsigned long>(MS_NOSUID) |
            static_cast<unsigned long>(MS_NODEV) |
            static_cast<unsigned long>(MS_NOEXEC);
        const std::string shm_opts = "mode=1777,size=" + std::to_string(shm_size_bytes);
        if (::mount("shm", "/dev/shm", "tmpfs", shm_flags, shm_opts.c_str()) < 0) {
            throw std::runtime_error(
                "mount(\"shm\", \"/dev/shm\", \"tmpfs\"): " + std::string(std::strerror(errno))
            );
        }
        if (verbose) {
            std::cerr << "catbox [info]: смонтирован изолированный /dev/shm (tmpfs, size="
                      << shm_size_bytes << ")\n";
        }
    }
}

std::vector<std::string> normalize_unique_container_paths(
    const std::vector<std::string>& raw_paths,
    bool forbid_root,
    std::string_view field_name
) {
    std::vector<std::string> normalized_paths;
    normalized_paths.reserve(raw_paths.size());
    for (const std::string& raw : raw_paths) {
        const std::optional<std::string> norm = normalize_container_abs_path(raw);
        if (!norm.has_value() || (forbid_root && *norm == "/")) {
            throw std::runtime_error(
                "недопустимый путь в " + std::string(field_name) + ": '" + raw + "'"
            );
        }
        bool duplicate = false;
        for (const std::string& existing : normalized_paths) {
            if (existing == *norm) {
                duplicate = true;
                break;
            }
        }
        if (!duplicate) {
            normalized_paths.push_back(*norm);
        }
    }
    return normalized_paths;
}

void remount_readonly_recursive(const std::string& safe_path) {
#ifdef SYS_mount_setattr
    struct CatboxMountAttr {
        std::uint64_t attr_set = 0;
        std::uint64_t attr_clr = 0;
        std::uint64_t propagation = 0;
        std::uint64_t userns_fd = 0;
    };
    CatboxMountAttr attr{};
    attr.attr_set = MOUNT_ATTR_RDONLY;
    const unsigned int flags =
        static_cast<unsigned int>(AT_RECURSIVE) |
        static_cast<unsigned int>(AT_SYMLINK_NOFOLLOW);
    if (::syscall(SYS_mount_setattr, AT_FDCWD, safe_path.c_str(), flags, &attr, sizeof(attr)) == 0) {
        return;
    }
    if (errno != ENOSYS && errno != EINVAL && errno != EPERM) {
        throw std::runtime_error(
            "mount_setattr(\"" + safe_path + "\", MOUNT_ATTR_RDONLY): " +
            std::string(std::strerror(errno))
        );
    }
#endif
    const unsigned long preserved = statvfs_preserved_mount_flags(safe_path.c_str());
    if (::mount(
            nullptr,
            safe_path.c_str(),
            nullptr,
            static_cast<unsigned long>(MS_BIND | MS_REMOUNT | MS_RDONLY) | preserved,
            nullptr
        ) < 0) {
        throw std::runtime_error(
            "mount(\"" + safe_path + "\", MS_BIND | MS_REMOUNT | MS_RDONLY): " +
            std::string(std::strerror(errno))
        );
    }
}

void apply_readonly_paths(const std::vector<std::string>& paths, bool verbose) {
    std::size_t applied_count = 0U;
    for (const std::string& path : paths) {
        const std::optional<std::string> normalized = normalize_container_abs_path(path);
        if (!normalized.has_value()) {
            throw std::runtime_error("недопустимый путь в readonlyPaths: '" + path + "'");
        }
        const std::string& safe_path = *normalized;
        if (safe_path == "/") {
            const unsigned long preserved = statvfs_preserved_mount_flags("/");
            if (::mount(
                    nullptr,
                    "/",
                    nullptr,
                    static_cast<unsigned long>(MS_BIND | MS_REMOUNT | MS_RDONLY) | preserved,
                    nullptr
                ) < 0) {
                throw std::runtime_error(
                    "mount(\"/\", MS_BIND | MS_REMOUNT | MS_RDONLY): " +
                    std::string(std::strerror(errno))
                );
            }
            ++applied_count;
            continue;
        }
        struct stat st{};
        if (!check_safe_container_path(safe_path, st)) {
            continue;
        }
        if (::mount(safe_path.c_str(), safe_path.c_str(), nullptr, MS_BIND | MS_REC, nullptr) < 0) {
            throw std::runtime_error(
                "mount(\"" + safe_path + "\", MS_BIND | MS_REC): " + std::string(std::strerror(errno))
            );
        }
        remount_readonly_recursive(safe_path);
        ++applied_count;
    }
    if (verbose && applied_count > 0U) {
        std::cerr << "catbox [info]: применено readonlyPaths: " << applied_count << "\n";
    }
}

void apply_masked_paths(const std::vector<std::string>& paths, bool verbose) {
    std::size_t applied_count = 0U;
    for (const std::string& path : paths) {
        const std::optional<std::string> normalized = normalize_container_abs_path(path);
        if (!normalized.has_value() || *normalized == "/") {
            throw std::runtime_error("корневой или недопустимый путь '" + path + "' не может быть указан в maskedPaths");
        }
        const std::string& safe_path = *normalized;
        struct stat st{};
        if (!check_safe_container_path(safe_path, st)) {
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            const unsigned long mask_dir_flags =
                static_cast<unsigned long>(MS_RDONLY) |
                static_cast<unsigned long>(MS_NOSUID) |
                static_cast<unsigned long>(MS_NODEV) |
                static_cast<unsigned long>(MS_NOEXEC);
            if (::mount("tmpfs", safe_path.c_str(), "tmpfs", mask_dir_flags, "mode=755,size=0") < 0) {
                throw std::runtime_error(
                    "mount(\"tmpfs\", \"" + safe_path + "\", MS_RDONLY): " +
                    std::string(std::strerror(errno))
                );
            }
        } else {
            if (::mount("/dev/null", safe_path.c_str(), nullptr, MS_BIND, nullptr) < 0) {
                throw std::runtime_error(
                    "mount(\"/dev/null\", \"" + safe_path + "\", MS_BIND): " +
                    std::string(std::strerror(errno))
                );
            }
        }
        ++applied_count;
    }
    if (verbose && applied_count > 0U) {
        std::cerr << "catbox [info]: применено maskedPaths: " << applied_count << "\n";
    }
}

void setup_mount_namespace(const ContainerConfig& config) {
    if (::mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) < 0) {
        throw std::runtime_error(
            "mount(\"/\", MS_REC | MS_PRIVATE): " + std::string(std::strerror(errno))
        );
    }

    if (::mount(config.rootfs_path.c_str(), config.rootfs_path.c_str(), nullptr, MS_BIND | MS_REC, nullptr) < 0) {
        throw std::runtime_error(
            "mount(\"" + config.rootfs_path + "\", MS_BIND | MS_REC): " + std::string(std::strerror(errno))
        );
    }

    if (::chdir(config.rootfs_path.c_str()) < 0) {
        throw std::runtime_error(
            "chdir(\"" + config.rootfs_path + "\"): " + std::string(std::strerror(errno))
        );
    }

    if (::syscall(SYS_pivot_root, ".", ".") < 0) {
        throw std::runtime_error(
            "pivot_root(\".\", \".\"): " + std::string(std::strerror(errno))
        );
    }

    if (::umount2(".", MNT_DETACH) < 0) {
        throw std::runtime_error(
            "umount2(\".\", MNT_DETACH): " + std::string(std::strerror(errno))
        );
    }

    if (::chdir("/") < 0) {
        throw std::runtime_error(
            "chdir(\"/\"): " + std::string(std::strerror(errno))
        );
    }

    ensure_safe_mountpoint_dir("/proc");

    if (::mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, nullptr) < 0) {
        throw std::runtime_error(
            "mount(\"proc\", \"/proc\", \"proc\", MS_NOSUID | MS_NODEV | MS_NOEXEC): " +
            std::string(std::strerror(errno))
        );
    }

    setup_dev_filesystem(config.mount_dev_shm, config.shm_size_bytes, config.verbose);
    apply_readonly_paths(config.readonly_paths, config.verbose);
    apply_masked_paths(config.masked_paths, config.verbose);

    if (config.readonly_rootfs) {
        const unsigned long preserved_flags = statvfs_preserved_mount_flags("/");
        if (::mount(
                nullptr,
                "/",
                nullptr,
                static_cast<unsigned long>(MS_BIND | MS_REMOUNT | MS_RDONLY) | preserved_flags,
                nullptr
            ) < 0) {
            throw std::runtime_error(
                "mount(\"/\", MS_BIND | MS_REMOUNT | MS_RDONLY): " +
                std::string(std::strerror(errno))
            );
        }
    }
}

void close_extra_fds() {
#ifdef SYS_close_range
    if (::syscall(SYS_close_range, 3U, ~0U, static_cast<unsigned int>(CLOSE_RANGE_CLOEXEC)) == 0) {
        return;
    }
#endif

    DIR* dir = ::opendir("/proc/self/fd");
    if (dir == nullptr) {
        throw std::runtime_error(
            "opendir(\"/proc/self/fd\"): " + std::string(std::strerror(errno))
        );
    }

    const int dir_fd = ::dirfd(dir);
    std::vector<int> fds_to_close;

    while (true) {
        errno = 0;
        const dirent* entry = ::readdir(dir);
        if (entry == nullptr) {
            if (errno != 0) {
                const int saved_errno = errno;
                ::closedir(dir);
                throw std::runtime_error(
                    "readdir(\"/proc/self/fd\"): " + std::string(std::strerror(saved_errno))
                );
            }
            break;
        }

        if (std::strcmp(entry->d_name, ".") == 0 || std::strcmp(entry->d_name, "..") == 0) {
            continue;
        }

        char* endptr = nullptr;
        errno = 0;
        const long parsed_fd = std::strtol(entry->d_name, &endptr, 10);
        if (errno != 0 || endptr == entry->d_name || *endptr != '\0' ||
            parsed_fd < 3 || parsed_fd > static_cast<long>(std::numeric_limits<int>::max())) {
            continue;
        }

        const int fd = static_cast<int>(parsed_fd);
        if (fd != dir_fd) {
            fds_to_close.push_back(fd);
        }
    }

    ::closedir(dir);

    for (int fd : fds_to_close) {
        ::close(fd);
    }
}

void sanitize_environment(const std::vector<std::string>& custom_env, std::uint32_t uid) {
    if (!custom_env.empty()) {
        if (::clearenv() != 0) {
            throw std::runtime_error("clearenv() вернул ошибку при очистке окружения процесса");
        }
        for (const std::string& entry : custom_env) {
            const std::string::size_type eq_pos = entry.find('=');
            if (eq_pos == std::string::npos || eq_pos == 0) {
                throw std::runtime_error("некорректная переменная окружения: '" + entry + "'");
            }
            const std::string name = entry.substr(0, eq_pos);
            const std::string value = entry.substr(eq_pos + 1);
            if (::setenv(name.c_str(), value.c_str(), 1) < 0) {
                throw std::runtime_error(
                    "setenv(\"" + name + "\"): " + std::string(std::strerror(errno))
                );
            }
        }
        return;
    }

    const char* raw_term = ::getenv("TERM");
    const std::string term = (raw_term != nullptr && raw_term[0] != '\0')
        ? std::string(raw_term)
        : std::string("xterm-256color");

    if (::clearenv() != 0) {
        throw std::runtime_error("clearenv() вернул ошибку при очистке окружения процесса");
    }

    const char* default_home = (uid == 0U) ? "/root" : "/";
    const char* default_user = (uid == 0U) ? "root" : "container";

    const struct {
        const char* name;
        const char* value;
    } env_vars[] = {
        {"PATH", "/bin:/usr/bin:/sbin:/usr/sbin"},
        {"HOME", default_home},
        {"USER", default_user},
        {"LOGNAME", default_user},
        {"TERM", term.c_str()},
    };

    for (const auto& entry : env_vars) {
        if (::setenv(entry.name, entry.value, 1) < 0) {
            throw std::runtime_error(
                "setenv(\"" + std::string(entry.name) + "\"): " + std::string(std::strerror(errno))
            );
        }
    }
}

[[noreturn]] void execute_command(const std::vector<std::string>& command) {
    if (command.empty()) {
        std::cerr << "catbox [init]: не передана команда для execvp()\n";
        ::_exit(1);
    }

    std::vector<char*> argv;
    argv.reserve(command.size() + 1);
    for (const auto& arg : command) {
        argv.push_back(const_cast<char*>(arg.c_str()));
    }
    argv.push_back(nullptr);

    ::execvp(argv[0], argv.data());

    std::cerr << "catbox [init]: execvp(\"" << argv[0] << "\"): "
              << std::strerror(errno) << "\n";
    ::_exit(127);
}

int child_entrypoint(void* arg) {
    auto* ctx = static_cast<ChildContext*>(arg);

    ctx->ready_pipe.close_read();
    ctx->sync_pipe.close_write();
    try {
        if (::prctl(PR_SET_PDEATHSIG, SIGKILL) < 0) {
            throw std::runtime_error(
                "prctl(PR_SET_PDEATHSIG, SIGKILL): " + std::string(std::strerror(errno))
            );
        }

        ::sigprocmask(SIG_SETMASK, &ctx->initial_sigmask, nullptr);

        ctx->ready_pipe.notify_proceed();
        ctx->ready_pipe.close_write();

        ctx->sync_pipe.wait_proceed();
        ctx->sync_pipe.close_read();

        if (ctx->config.new_session || ::isatty(STDIN_FILENO) == 0) {
            if (::setsid() < 0) {
                throw std::runtime_error(
                    "setsid(): " + std::string(std::strerror(errno))
                );
            }
        }

        setup_uts_namespace(ctx->config.hostname);
        if (ctx->config.network_mode == NetworkMode::None) {
            setup_loopback_interface(ctx->config.verbose);
        }
        setup_mount_namespace(ctx->config);
        if (!ctx->config.working_dir.empty() && ctx->config.working_dir != "/") {
            if (::chdir(ctx->config.working_dir.c_str()) < 0) {
                throw std::runtime_error(
                    "chdir(\"" + ctx->config.working_dir + "\"): " +
                    std::string(std::strerror(errno))
                );
            }
        }
        close_extra_fds();
        sanitize_environment(ctx->config.env, ctx->config.uid);
        apply_rlimits(ctx->config.rlimits, ctx->config.verbose);

        if (!ctx->config.no_new_privileges && ctx->compiled_seccomp != nullptr) {
            install_seccomp_bpf(
                *ctx->compiled_seccomp,
                ctx->seccomp_default_action,
                ctx->config.verbose
            );
        }

        const OciCapabilities effective_caps = ctx->config.capabilities.has_value()
            ? *ctx->config.capabilities
            : default_oci_capabilities();
        apply_capabilities_and_user(effective_caps, ctx->config.uid, ctx->config.gid, ctx->config.verbose);

        if (ctx->config.no_new_privileges) {
            apply_no_new_privileges(ctx->config.verbose);
            if (ctx->compiled_seccomp != nullptr) {
                install_seccomp_bpf(
                    *ctx->compiled_seccomp,
                    ctx->seccomp_default_action,
                    ctx->config.verbose
                );
            }
        }

        execute_command(ctx->config.command);
    } catch (const std::exception& e) {
        std::cerr << "catbox [init]: " << e.what() << "\n";
        ::_exit(1);
    } catch (...) {
        std::cerr << "catbox [init]: необработанное исключение при инициализации контейнера\n";
        ::_exit(1);
    }

    return 1;
}

void log_collected_metrics(const CgroupMetrics& metrics) {
    std::cerr << "catbox [info]: метрики cgroup v2:";
    if (metrics.cpu.has_value()) {
        if (metrics.cpu->usage_usec.has_value()) {
            std::cerr << " cpu.usage_usec=" << *metrics.cpu->usage_usec;
        }
        if (metrics.cpu->user_usec.has_value()) {
            std::cerr << " cpu.user_usec=" << *metrics.cpu->user_usec;
        }
        if (metrics.cpu->system_usec.has_value()) {
            std::cerr << " cpu.system_usec=" << *metrics.cpu->system_usec;
        }
        if (metrics.cpu->nr_periods.has_value()) {
            std::cerr << " cpu.nr_periods=" << *metrics.cpu->nr_periods;
        }
        if (metrics.cpu->nr_throttled.has_value()) {
            std::cerr << " cpu.nr_throttled=" << *metrics.cpu->nr_throttled;
        }
        if (metrics.cpu->throttled_usec.has_value()) {
            std::cerr << " cpu.throttled_usec=" << *metrics.cpu->throttled_usec;
        }
    }
    if (metrics.memory_current_bytes.has_value()) {
        std::cerr << " memory.current=" << *metrics.memory_current_bytes;
    }
    if (metrics.memory_peak_bytes.has_value()) {
        std::cerr << " memory.peak=" << *metrics.memory_peak_bytes;
    }
    if (metrics.pids_current.has_value()) {
        std::cerr << " pids.current=" << *metrics.pids_current;
    }
    if (metrics.pids_peak.has_value()) {
        std::cerr << " pids.peak=" << *metrics.pids_peak;
    }
    std::cerr << "\n";
}

}

std::vector<DeviceNodeSpec> default_dev_nodes() {
    return std::vector<DeviceNodeSpec>(
        kDefaultDevNodes,
        kDefaultDevNodes + sizeof(kDefaultDevNodes) / sizeof(kDefaultDevNodes[0])
    );
}

void apply_no_new_privileges(bool verbose) {
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1UL, 0UL, 0UL, 0UL) < 0) {
        throw std::runtime_error(
            "prctl(PR_SET_NO_NEW_PRIVS, 1): " + std::string(std::strerror(errno))
        );
    }
    if (verbose) {
        std::cerr << "catbox [info]: установлен флаг ядра PR_SET_NO_NEW_PRIVS=1\n";
    }
}

void apply_rlimits(const std::vector<OciRlimit>& rlimits, bool verbose) {
    if (rlimits.empty()) {
        return;
    }
    validate_rlimits(rlimits);

    using RlimitResource = decltype(RLIMIT_NOFILE);
    for (const OciRlimit& rl : rlimits) {
        const std::optional<int> resource = parse_rlimit_type(rl.type);
        if (!resource.has_value()) {
            throw std::runtime_error("неизвестный тип rlimit: '" + rl.type + "'");
        }
        struct rlimit lim{};
        lim.rlim_cur = static_cast<rlim_t>(rl.soft);
        lim.rlim_max = static_cast<rlim_t>(rl.hard);
        if (::setrlimit(static_cast<RlimitResource>(*resource), &lim) < 0) {
            throw std::runtime_error(
                "setrlimit(" + rl.type + ", soft=" + std::to_string(rl.soft) +
                ", hard=" + std::to_string(rl.hard) + "): " + std::string(std::strerror(errno))
            );
        }
    }

    if (verbose) {
        std::cerr << "catbox [info]: применено ограничений rlimits: " << rlimits.size() << "\n";
    }
}

int spawn_container_process(
    const ContainerConfig& config,
    CgroupMetrics* metrics_out,
    ContainerRunStats* stats_out
) {
    if (metrics_out != nullptr) {
        *metrics_out = CgroupMetrics{};
    }
    if (stats_out != nullptr) {
        *stats_out = ContainerRunStats{};
    }

    ScopedSpawnLock spawn_lock;

    if (config.command.empty() || config.command[0].empty()) {
        throw std::runtime_error("не указана команда для выполнения в контейнере");
    }
    for (const std::string& arg : config.command) {
        if (arg.find('\0') != std::string::npos) {
            throw std::runtime_error("аргумент команды контейнера содержит нулевой байт");
        }
    }
    if (!is_valid_hostname(config.hostname)) {
        throw std::runtime_error("недопустимое имя хоста: '" + config.hostname + "'");
    }
    if (!config.working_dir.empty() && !is_valid_container_abs_path(config.working_dir)) {
        throw std::runtime_error("недопустимый рабочий каталог: '" + config.working_dir + "'");
    }

    std::unique_ptr<char, CFreeDeleter> resolved_raw(::realpath(config.rootfs_path.c_str(), nullptr));
    if (!resolved_raw) {
        const int err = errno;
        if (err == ENOENT) {
            throw std::runtime_error("путь rootfs не существует: " + config.rootfs_path);
        }
        if (err == ENOTDIR) {
            throw std::runtime_error("путь rootfs не является каталогом: " + config.rootfs_path);
        }
        throw std::runtime_error(
            "realpath(\"" + config.rootfs_path + "\"): " + std::string(std::strerror(err))
        );
    }

    const std::string canonical_rootfs(resolved_raw.get());
    resolved_raw.reset();

    struct stat rootfs_st{};
    if (::stat(canonical_rootfs.c_str(), &rootfs_st) < 0) {
        throw std::runtime_error(
            "stat(\"" + canonical_rootfs + "\"): " + std::string(std::strerror(errno))
        );
    }
    if (!S_ISDIR(rootfs_st.st_mode)) {
        throw std::runtime_error(
            "путь rootfs не является каталогом: " + canonical_rootfs
        );
    }
    if (canonical_rootfs == "/") {
        throw std::runtime_error("корневой каталог хоста '/' не может использоваться в качестве rootfs");
    }

    ContainerConfig resolved_config = config;
    resolved_config.rootfs_path = canonical_rootfs;

    validate_rlimits(resolved_config.rlimits);
    resolved_config.masked_paths =
        normalize_unique_container_paths(resolved_config.masked_paths, true, "maskedPaths");
    resolved_config.readonly_paths =
        normalize_unique_container_paths(resolved_config.readonly_paths, false, "readonlyPaths");
    if (resolved_config.mount_dev_shm && resolved_config.shm_size_bytes < 4096U) {
        throw std::runtime_error("размер /dev/shm должен быть >= 4096 байт");
    }

    std::optional<std::vector<SeccompFilterInstruction>> compiled_seccomp;
    std::string_view seccomp_default_action;
    if (resolved_config.seccomp.has_value()) {
        compiled_seccomp = compile_seccomp_bpf(*resolved_config.seccomp);
        seccomp_default_action = resolved_config.seccomp->default_action;
    }

    SyncPipe ready_pipe;
    SyncPipe sync_pipe;
    MmapStack stack(DEFAULT_STACK_SIZE);
    std::optional<CgroupManager> cgroup;
    ScopedSignalMask startup_mask;

    ChildContext ctx{
        resolved_config,
        ready_pipe,
        sync_pipe,
        startup_mask.old_mask(),
        compiled_seccomp.has_value() ? &(*compiled_seccomp) : nullptr,
        seccomp_default_action
    };

    const auto start_time = std::chrono::steady_clock::now();
    int clone_flags = CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC | SIGCHLD;
    if (resolved_config.network_mode == NetworkMode::None) {
        clone_flags |= CLONE_NEWNET;
    }
    const pid_t child_pid = ::clone(child_entrypoint, stack.top(), clone_flags, &ctx);

    if (child_pid < 0) {
        throw std::runtime_error(
            std::string("clone(CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC") +
            (resolved_config.network_mode == NetworkMode::None ? " | CLONE_NEWNET): " : "): ") +
            std::string(std::strerror(errno))
        );
    }

    ScopedChildProcess child(child_pid);
    ScopedParentSignals signal_guard(child_pid, resolved_config.new_session);
    startup_mask.restore();

    ready_pipe.close_write();
    sync_pipe.close_read();

    if (resolved_config.verbose) {
        std::cerr << "catbox [info]: создан процесс инициализации контейнера (PID в пространстве имён хоста: "
                  << child_pid << ")\n";
    }

    const std::string effective_id = resolved_config.container_id.empty()
        ? ("cg-" + std::to_string(static_cast<long>(child_pid)))
        : resolved_config.container_id;

    cgroup.emplace(effective_id, resolved_config.verbose);
    if (resolved_config.memory_limit_bytes.has_value()) {
        cgroup->set_memory_limit(*resolved_config.memory_limit_bytes);
    }
    if (resolved_config.cpu_limit.has_value()) {
        cgroup->set_cpu_limit(
            resolved_config.cpu_limit->quota_us,
            resolved_config.cpu_limit->period_us
        );
    }
    if (resolved_config.pids_limit.has_value()) {
        cgroup->set_pids_limit(*resolved_config.pids_limit);
    }
    cgroup->attach_process(child_pid);

    ready_pipe.wait_proceed();
    ready_pipe.close_read();

    sync_pipe.notify_proceed();
    sync_pipe.close_write();

    std::optional<int> term_signal;
    const int exit_code = child.wait(&term_signal);
    const auto end_time = std::chrono::steady_clock::now();
    signal_guard.restore();

    const auto raw_wall_usec = std::chrono::duration_cast<std::chrono::microseconds>(end_time - start_time).count();
    const std::uint64_t wall_time_usec = raw_wall_usec > 0
        ? static_cast<std::uint64_t>(raw_wall_usec)
        : std::uint64_t{0};

    const bool need_stats = (stats_out != nullptr) || (resolved_config.stats_mode != StatsOutputMode::None);
    const bool need_metrics = (metrics_out != nullptr) || resolved_config.verbose || need_stats;

    CgroupMetrics collected_metrics;
    if (need_metrics) {
        try {
            collected_metrics = cgroup->collect_metrics();
            if (metrics_out != nullptr) {
                *metrics_out = collected_metrics;
            }
            if (resolved_config.verbose && collected_metrics.has_any()) {
                log_collected_metrics(collected_metrics);
            }
        } catch (const std::exception& e) {
            if (resolved_config.verbose || resolved_config.stats_mode != StatsOutputMode::None) {
                std::cerr << "catbox [warn]: не удалось собрать метрики cgroup v2: "
                          << e.what() << "\n";
            }
        }
    }

    cgroup.reset();

    if (need_stats) {
        try {
            ContainerRunStats run_stats;
            run_stats.container_id = effective_id;
            run_stats.exit_code = exit_code;
            run_stats.term_signal = term_signal;
            run_stats.wall_time_usec = wall_time_usec;
            if (resolved_config.memory_limit_bytes.has_value()) {
                const std::uint64_t page_bytes = static_cast<std::uint64_t>(get_page_size());
                run_stats.memory_limit_bytes =
                    (*resolved_config.memory_limit_bytes / page_bytes) * page_bytes;
            }
            run_stats.cpu_limit = resolved_config.cpu_limit;
            run_stats.pids_limit = resolved_config.pids_limit;
            run_stats.metrics = std::move(collected_metrics);

            if (stats_out != nullptr) {
                *stats_out = run_stats;
            }

            if (resolved_config.stats_mode == StatsOutputMode::Text) {
                std::cerr << format_container_stats_text(run_stats);
            } else if (resolved_config.stats_mode == StatsOutputMode::Json) {
                std::cerr << format_container_stats_json(run_stats);
            }
        } catch (const std::exception& e) {
            if (resolved_config.verbose || resolved_config.stats_mode != StatsOutputMode::None) {
                std::cerr << "catbox [warn]: не удалось сформировать статистику контейнера: "
                          << e.what() << "\n";
            }
        }
    }

    return exit_code;
}

}
