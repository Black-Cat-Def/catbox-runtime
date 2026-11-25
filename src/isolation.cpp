#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "isolation.hpp"
#include "sync.hpp"

#include <cerrno>
#include <csignal>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <filesystem>
#include <iostream>
#include <limits>
#include <sched.h>
#include <stdexcept>
#include <string>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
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

namespace catbox {

namespace {

constexpr std::size_t DEFAULT_STACK_SIZE = 4U * 1024U * 1024U;

volatile sig_atomic_t g_child_pid = -1;

extern "C" {
static void forward_signal_handler(int sig) {
    const int saved_errno = errno;
    const pid_t pid = static_cast<pid_t>(g_child_pid);
    if (pid > 0) {
        ::kill(pid, sig);
    }
    errno = saved_errno;
}
}

struct ChildContext {
    const ContainerConfig& config;
    SyncPipe& sync_pipe;
};

std::size_t get_page_size() noexcept {
    const long page_size = ::sysconf(_SC_PAGESIZE);
    if (page_size <= 0) {
        return 4096U;
    }
    return static_cast<std::size_t>(page_size);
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
                "Не удалось выделить память под стек процесса: " + std::string(std::strerror(errno))
            );
        }

        if (::mprotect(mapping_, page_size_, PROT_NONE) < 0) {
            const int saved_errno = errno;
            ::munmap(mapping_, total_size_);
            mapping_ = nullptr;
            throw std::runtime_error(
                "Не удалось защитить guard page стека (mprotect): " + std::string(std::strerror(saved_errno))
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
            active_ = false;
        }
    }

    ScopedChildProcess(const ScopedChildProcess&) = delete;
    ScopedChildProcess& operator=(const ScopedChildProcess&) = delete;

    int wait() {
        if (!active_) {
            throw std::runtime_error("Повторное ожидание уже завершенного дочернего процесса");
        }

        int status = 0;
        while (::waitpid(pid_, &status, 0) < 0) {
            if (errno == EINTR) {
                continue;
            }
            const int saved_errno = errno;
            throw std::runtime_error(
                "Ошибка при ожидании дочернего процесса: " + std::string(std::strerror(saved_errno))
            );
        }

        active_ = false;

        if (WIFEXITED(status)) {
            return WEXITSTATUS(status);
        }
        if (WIFSIGNALED(status)) {
            return 128 + WTERMSIG(status);
        }
        return 1;
    }

private:
    pid_t pid_ = -1;
    bool active_ = false;
};

class ScopedParentSignals {
public:
    ScopedParentSignals(pid_t child_pid, bool new_session) {
        g_child_pid = static_cast<sig_atomic_t>(child_pid);

        const bool interactive_same_session = (::isatty(STDIN_FILENO) != 0) && !new_session;

        install(SIGPIPE, SIG_IGN);
        install(SIGTERM, forward_signal_handler);
        install(SIGHUP, forward_signal_handler);
        install(SIGINT, interactive_same_session ? SIG_IGN : forward_signal_handler);
        install(SIGQUIT, interactive_same_session ? SIG_IGN : forward_signal_handler);
    }

    ~ScopedParentSignals() {
        for (std::size_t i = count_; i > 0; --i) {
            const SavedSignal& entry = entries_[i - 1];
            ::sigaction(entry.sig, &entry.old_act, nullptr);
        }
        g_child_pid = -1;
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
            for (std::size_t i = count_; i > 0; --i) {
                const SavedSignal& entry = entries_[i - 1];
                ::sigaction(entry.sig, &entry.old_act, nullptr);
            }
            count_ = 0;
            g_child_pid = -1;
            throw std::runtime_error(
                "Не удалось настроить обработчик сигнала: " + std::string(std::strerror(saved_errno))
            );
        }

        entries_[count_++] = SavedSignal{sig, old_act};
    }

    SavedSignal entries_[5]{};
    std::size_t count_ = 0;
};

void setup_uts_namespace(const std::string& hostname) {
    if (hostname.empty()) {
        throw std::runtime_error("Имя хоста контейнера не может быть пустым");
    }

    if (::sethostname(hostname.data(), hostname.size()) < 0) {
        throw std::runtime_error(
            "Не удалось установить имя хоста (" + hostname + "): " + std::string(std::strerror(errno))
        );
    }
}

void setup_mount_namespace(const std::string& rootfs_path_str) {
    if (::mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) < 0) {
        throw std::runtime_error(
            "Ошибка настройки MS_PRIVATE для монтирования: " + std::string(std::strerror(errno))
        );
    }

    if (::mount(rootfs_path_str.c_str(), rootfs_path_str.c_str(), nullptr, MS_BIND | MS_REC, nullptr) < 0) {
        throw std::runtime_error(
            "Ошибка bind mount rootfs (" + rootfs_path_str + "): " + std::string(std::strerror(errno))
        );
    }

    if (::chdir(rootfs_path_str.c_str()) < 0) {
        throw std::runtime_error(
            "Не удалось перейти в директорию rootfs (" + rootfs_path_str + "): " +
            std::string(std::strerror(errno))
        );
    }

    if (::syscall(SYS_pivot_root, ".", ".") < 0) {
        throw std::runtime_error(
            "Системный вызов pivot_root(\".\", \".\") завершился ошибкой: " +
            std::string(std::strerror(errno))
        );
    }

    if (::umount2(".", MNT_DETACH) < 0) {
        throw std::runtime_error(
            "Не удалось отмонтировать старый корень (umount2 \".\"): " +
            std::string(std::strerror(errno))
        );
    }

    if (::chdir("/") < 0) {
        throw std::runtime_error(
            "Не удалось перейти в новый корень (chdir /): " + std::string(std::strerror(errno))
        );
    }

    std::error_code ec;
    std::filesystem::create_directories("/proc", ec);
    if (ec && !std::filesystem::exists("/proc", ec)) {
        throw std::runtime_error("Не удалось создать директорию /proc: " + ec.message());
    }

    if (::mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, nullptr) < 0) {
        throw std::runtime_error("Не удалось смонтировать /proc: " + std::string(std::strerror(errno)));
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
            "Не удалось открыть /proc/self/fd для закрытия унаследованных дескрипторов: " +
            std::string(std::strerror(errno))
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
                    "Ошибка чтения /proc/self/fd: " + std::string(std::strerror(saved_errno))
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

void sanitize_environment() {
    const char* raw_term = ::getenv("TERM");
    const std::string term = (raw_term != nullptr && raw_term[0] != '\0')
        ? std::string(raw_term)
        : std::string("xterm-256color");

    if (::clearenv() != 0) {
        throw std::runtime_error("Не удалось очистить переменные окружения контейнера (clearenv)");
    }

    const struct {
        const char* name;
        const char* value;
    } env_vars[] = {
        {"PATH", "/bin:/usr/bin:/sbin:/usr/sbin"},
        {"HOME", "/root"},
        {"USER", "root"},
        {"LOGNAME", "root"},
        {"TERM", term.c_str()},
    };

    for (const auto& entry : env_vars) {
        if (::setenv(entry.name, entry.value, 1) < 0) {
            throw std::runtime_error(
                "Не удалось установить переменную окружения " + std::string(entry.name) + ": " +
                std::string(std::strerror(errno))
            );
        }
    }
}

[[noreturn]] void execute_command(const std::vector<std::string>& command) {
    if (command.empty()) {
        std::cerr << "[catbox] Ошибка: команда для запуска пуста\n";
        ::_exit(1);
    }

    std::vector<char*> argv;
    argv.reserve(command.size() + 1);
    for (const auto& arg : command) {
        argv.push_back(const_cast<char*>(arg.c_str()));
    }
    argv.push_back(nullptr);

    ::execvp(argv[0], argv.data());

    std::cerr << "[catbox] Ошибка при запуске '" << argv[0] << "': "
              << std::strerror(errno) << "\n";
    ::_exit(127);
}

int child_entrypoint(void* arg) {
    auto* ctx = static_cast<ChildContext*>(arg);

    ctx->sync_pipe.close_write();
    try {
        if (::prctl(PR_SET_PDEATHSIG, SIGKILL) < 0) {
            throw std::runtime_error(
                "Не удалось настроить PR_SET_PDEATHSIG: " + std::string(std::strerror(errno))
            );
        }

        ctx->sync_pipe.wait_proceed();
        ctx->sync_pipe.close_read();

        if (ctx->config.new_session || ::isatty(STDIN_FILENO) == 0) {
            if (::setsid() < 0) {
                throw std::runtime_error(
                    "Не удалось создать новую сессию (setsid): " + std::string(std::strerror(errno))
                );
            }
        }

        setup_uts_namespace(ctx->config.hostname);
        setup_mount_namespace(ctx->config.rootfs_path);
        close_extra_fds();
        sanitize_environment();

        execute_command(ctx->config.command);
    } catch (const std::exception& e) {
        std::cerr << "[catbox] Ошибка внутри контейнера: " << e.what() << "\n";
        ::_exit(1);
    } catch (...) {
        std::cerr << "[catbox] Неизвестная ошибка внутри контейнера\n";
        ::_exit(1);
    }

    return 1;
}

} // namespace

int spawn_container_process(const ContainerConfig& config) {
    std::error_code ec;
    if (!std::filesystem::exists(config.rootfs_path, ec)) {
        throw std::runtime_error("Указанный путь rootfs не существует: " + config.rootfs_path);
    }

    const std::filesystem::path canonical_rootfs = std::filesystem::canonical(config.rootfs_path, ec);
    if (ec) {
        throw std::runtime_error(
            "Не удалось разрешить путь rootfs (" + config.rootfs_path + "): " + ec.message()
        );
    }

    if (!std::filesystem::is_directory(canonical_rootfs, ec)) {
        throw std::runtime_error(
            "Указанный rootfs не является директорией: " + canonical_rootfs.string()
        );
    }

    ContainerConfig resolved_config = config;
    resolved_config.rootfs_path = canonical_rootfs.string();

    SyncPipe sync_pipe;
    MmapStack stack(DEFAULT_STACK_SIZE);
    ChildContext ctx{resolved_config, sync_pipe};

    const int clone_flags = CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC | SIGCHLD;
    const pid_t child_pid = ::clone(child_entrypoint, stack.top(), clone_flags, &ctx);

    if (child_pid < 0) {
        throw std::runtime_error(
            "Системный вызов clone завершился ошибкой: " + std::string(std::strerror(errno))
        );
    }

    ScopedChildProcess child(child_pid);
    ScopedParentSignals signal_guard(child_pid, resolved_config.new_session);

    if (resolved_config.verbose) {
        std::cerr << "[catbox] Процесс контейнера успешно порожден (хостовый PID=" << child_pid << ")\n";
    }

    sync_pipe.close_read();
    sync_pipe.notify_proceed();
    sync_pipe.close_write();

    return child.wait();
}

} // namespace catbox
