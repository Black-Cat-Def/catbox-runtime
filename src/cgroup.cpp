#include "cgroup.hpp"

#include <cerrno>
#include <cstddef>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <iostream>
#include <linux/magic.h>
#include <optional>
#include <stdexcept>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <unistd.h>
#include <utility>

#ifndef CGROUP2_SUPER_MAGIC
#define CGROUP2_SUPER_MAGIC 0x63677270
#endif

namespace catbox {

namespace {

bool is_container_id_char(char ch) {
    return (ch >= 'a' && ch <= 'z') ||
           (ch >= 'A' && ch <= 'Z') ||
           (ch >= '0' && ch <= '9') ||
           ch == '-' ||
           ch == '_' ||
           ch == '.';
}

bool is_ascii_space(char ch) {
    return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r';
}

bool contains_controller(const std::vector<std::string>& list, std::string_view name) {
    for (const auto& item : list) {
        if (item == name) {
            return true;
        }
    }
    return false;
}

constexpr std::size_t kMaxCgroupFileBytes = 64U * 1024U;

std::optional<std::string> read_cgroup_file(const std::filesystem::path& file_path, int& err_out) {
    err_out = 0;
    int open_flags = O_RDONLY | O_CLOEXEC;
#ifdef O_NOFOLLOW
    open_flags |= O_NOFOLLOW;
#endif
#ifdef O_NONBLOCK
    open_flags |= O_NONBLOCK;
#endif
    int fd = -1;
    while (true) {
        fd = ::open(file_path.c_str(), open_flags);
        if (fd >= 0) {
            break;
        }
        if (errno == EINTR) {
            continue;
        }
        err_out = errno;
        return std::nullopt;
    }

    struct stat st{};
    if (::fstat(fd, &st) < 0) {
        err_out = errno;
        ::close(fd);
        return std::nullopt;
    }
    if (!S_ISREG(st.st_mode)) {
        err_out = S_ISDIR(st.st_mode) ? EISDIR : EINVAL;
        ::close(fd);
        return std::nullopt;
    }

    std::string content;
    char buf[4096];
    while (true) {
        const ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n > 0) {
            const std::size_t chunk_size = static_cast<std::size_t>(n);
            if (chunk_size > kMaxCgroupFileBytes - content.size()) {
                err_out = EFBIG;
                ::close(fd);
                return std::nullopt;
            }
            content.append(buf, chunk_size);
            continue;
        }
        if (n == 0) {
            break;
        }
        if (errno == EINTR) {
            continue;
        }
        err_out = errno;
        ::close(fd);
        return std::nullopt;
    }

    if (::close(fd) < 0 && errno != EINTR) {
        err_out = errno;
        return std::nullopt;
    }

    return content;
}

bool write_cgroup_file(const std::filesystem::path& file_path, std::string_view payload, int& err_out) {
    err_out = 0;
    int open_flags = O_WRONLY | O_CLOEXEC;
#ifdef O_NOFOLLOW
    open_flags |= O_NOFOLLOW;
#endif
#ifdef O_NONBLOCK
    open_flags |= O_NONBLOCK;
#endif
    int fd = -1;
    while (true) {
        fd = ::open(file_path.c_str(), open_flags);
        if (fd >= 0) {
            break;
        }
        if (errno == EINTR) {
            continue;
        }
        err_out = errno;
        return false;
    }

    struct stat st{};
    if (::fstat(fd, &st) < 0) {
        err_out = errno;
        ::close(fd);
        return false;
    }
    if (!S_ISREG(st.st_mode)) {
        err_out = S_ISDIR(st.st_mode) ? EISDIR : EINVAL;
        ::close(fd);
        return false;
    }

    std::size_t written_total = 0;
    while (written_total < payload.size()) {
        const ssize_t n = ::write(
            fd,
            payload.data() + written_total,
            payload.size() - written_total
        );
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            err_out = errno;
            ::close(fd);
            return false;
        }
        if (n == 0) {
            err_out = EIO;
            ::close(fd);
            return false;
        }
        written_total += static_cast<std::size_t>(n);
    }

    if (::close(fd) < 0 && errno != EINTR) {
        err_out = errno;
        return false;
    }

    return true;
}

void enable_controllers_in_dir(
    const std::filesystem::path& dir,
    bool verbose,
    std::vector<std::string>* enabled_out
) {
    const std::filesystem::path controllers_path = dir / "cgroup.controllers";
    int read_err = 0;
    const std::optional<std::string> controllers_raw = read_cgroup_file(controllers_path, read_err);
    if (!controllers_raw.has_value()) {
        if (read_err != ENOENT && verbose) {
            std::cerr << "catbox [warn]: read(\"" << controllers_path.string() << "\"): "
                      << std::strerror(read_err) << "\n";
        }
        return;
    }

    const std::vector<std::string> available = parse_cgroup_controllers(*controllers_raw);

    const std::filesystem::path subtree_path = dir / "cgroup.subtree_control";
    int subtree_err = 0;
    const std::optional<std::string> subtree_raw = read_cgroup_file(subtree_path, subtree_err);
    const std::vector<std::string> already_enabled = subtree_raw.has_value()
        ? parse_cgroup_controllers(*subtree_raw)
        : std::vector<std::string>{};

    constexpr std::string_view kTargetControllers[] = {"memory", "cpu", "pids"};
    for (const std::string_view ctrl : kTargetControllers) {
        if (!contains_controller(available, ctrl)) {
            continue;
        }

        if (contains_controller(already_enabled, ctrl)) {
            if (enabled_out != nullptr && !contains_controller(*enabled_out, ctrl)) {
                enabled_out->emplace_back(ctrl);
            }
            continue;
        }

        const std::string payload = "+" + std::string(ctrl);
        int write_err = 0;
        if (write_cgroup_file(subtree_path, payload, write_err)) {
            if (enabled_out != nullptr && !contains_controller(*enabled_out, ctrl)) {
                enabled_out->emplace_back(ctrl);
            }
        } else if (verbose) {
            std::cerr << "catbox [warn]: write(\"" << subtree_path.string() << "\", \""
                      << payload << "\"): " << std::strerror(write_err) << "\n";
        }
    }
}

std::string join_controllers(const std::vector<std::string>& list) {
    if (list.empty()) {
        return "нет";
    }
    std::string out;
    for (std::size_t i = 0; i < list.size(); ++i) {
        if (i > 0) {
            out.push_back(' ');
        }
        out += list[i];
    }
    return out;
}

std::uint64_t get_cgroup_page_size() noexcept {
    static const std::uint64_t cached = []() noexcept {
        const long page_size = ::sysconf(_SC_PAGESIZE);
        if (page_size <= 0) {
            return std::uint64_t{4096};
        }
        return static_cast<std::uint64_t>(page_size);
    }();
    return cached;
}

}

bool is_valid_container_id(std::string_view id) {
    if (id.empty() || id.size() > 64U) {
        return false;
    }

    if (id.front() == '.' || id.front() == '-') {
        return false;
    }

    char prev = '\0';
    for (char ch : id) {
        if (!is_container_id_char(ch)) {
            return false;
        }
        if (ch == '.' && prev == '.') {
            return false;
        }
        prev = ch;
    }

    return true;
}

std::vector<std::string> parse_cgroup_controllers(std::string_view raw_content) {
    std::vector<std::string> result;
    std::size_t pos = 0;

    while (pos < raw_content.size()) {
        while (pos < raw_content.size() && is_ascii_space(raw_content[pos])) {
            ++pos;
        }
        if (pos >= raw_content.size()) {
            break;
        }

        const std::size_t start = pos;
        while (pos < raw_content.size() && !is_ascii_space(raw_content[pos])) {
            ++pos;
        }

        const std::string_view token = raw_content.substr(start, pos - start);
        if (!contains_controller(result, token)) {
            result.emplace_back(token);
        }
    }

    return result;
}

CgroupManager::CgroupManager(
    std::string_view container_id,
    bool verbose,
    const std::filesystem::path& mount_root,
    bool verify_cgroup2_fs
)
    : verbose_(verbose) {
    if (!is_valid_container_id(container_id)) {
        throw std::runtime_error(
            "некорректный идентификатор контрольной группы: '" + std::string(container_id) + "'"
        );
    }

    if (verify_cgroup2_fs) {
        struct statfs fs_stat{};
        if (::statfs(mount_root.c_str(), &fs_stat) < 0) {
            throw std::runtime_error(
                "statfs(\"" + mount_root.string() + "\"): " + std::strerror(errno)
            );
        }
        if (static_cast<unsigned long>(fs_stat.f_type) != static_cast<unsigned long>(CGROUP2_SUPER_MAGIC)) {
            throw std::runtime_error(
                "в '" + mount_root.string() +
                "' не смонтирована единая иерархия cgroups v2 (ожидался CGROUP2_SUPER_MAGIC)"
            );
        }
    }

    parent_dir_ = mount_root / "catbox";
    cgroup_dir_ = parent_dir_ / std::string(container_id);
    try {
        delegate_controllers(mount_root, verify_cgroup2_fs);
    } catch (...) {
        cleanup();
        throw;
    }

    if (verbose_) {
        std::cerr << "catbox [info]: создана контрольная группа cgroup v2: "
                  << cgroup_dir_.string() << "\n";
        std::cerr << "catbox [info]: доступные контроллеры cgroup v2 ("
                  << cgroup_dir_.string() << "): " << join_controllers(controllers_) << "\n";
    }
}

CgroupManager::~CgroupManager() {
    cleanup();
}

CgroupManager::CgroupManager(CgroupManager&& other) noexcept
    : parent_dir_(std::move(other.parent_dir_)),
      cgroup_dir_(std::move(other.cgroup_dir_)),
      controllers_(std::move(other.controllers_)),
      verbose_(other.verbose_),
      active_(other.active_) {
    other.active_ = false;
    other.verbose_ = false;
}

CgroupManager& CgroupManager::operator=(CgroupManager&& other) noexcept {
    if (this != &other) {
        cleanup();
        parent_dir_ = std::move(other.parent_dir_);
        cgroup_dir_ = std::move(other.cgroup_dir_);
        controllers_ = std::move(other.controllers_);
        verbose_ = other.verbose_;
        active_ = other.active_;
        other.active_ = false;
        other.verbose_ = false;
    }
    return *this;
}

void CgroupManager::delegate_controllers(
    const std::filesystem::path& mount_root,
    bool verify_cgroup2_fs
) {
    if (::mkdir(cgroup_dir_.c_str(), 0755U) == 0) {
        active_ = true;
        int leaf_err = 0;
        const std::optional<std::string> leaf_raw =
            read_cgroup_file(cgroup_dir_ / "cgroup.controllers", leaf_err);
        if (leaf_raw.has_value()) {
            std::vector<std::string> fast_controllers = parse_cgroup_controllers(*leaf_raw);
            if (contains_controller(fast_controllers, "memory") &&
                contains_controller(fast_controllers, "cpu") &&
                contains_controller(fast_controllers, "pids")) {
                controllers_ = std::move(fast_controllers);
                return;
            }
        }
    } else if (errno != ENOENT) {
        throw std::runtime_error(
            "mkdir(\"" + cgroup_dir_.string() + "\"): " + std::strerror(errno)
        );
    }

    enable_controllers_in_dir(mount_root, verbose_, nullptr);

    std::vector<std::string> parent_enabled;
    if (!active_) {
        if (::mkdir(parent_dir_.c_str(), 0755U) < 0 && errno != EEXIST) {
            throw std::runtime_error(
                "mkdir(\"" + parent_dir_.string() + "\"): " + std::strerror(errno)
            );
        }

        enable_controllers_in_dir(parent_dir_, verbose_, &parent_enabled);

        if (::mkdir(cgroup_dir_.c_str(), 0755U) < 0) {
            throw std::runtime_error(
                "mkdir(\"" + cgroup_dir_.string() + "\"): " + std::strerror(errno)
            );
        }

        active_ = true;
    } else {
        enable_controllers_in_dir(parent_dir_, verbose_, &parent_enabled);
    }

    int leaf_err = 0;
    const std::optional<std::string> leaf_raw = read_cgroup_file(cgroup_dir_ / "cgroup.controllers", leaf_err);
    if (leaf_raw.has_value()) {
        controllers_ = parse_cgroup_controllers(*leaf_raw);
    } else if (!verify_cgroup2_fs) {
        controllers_ = std::move(parent_enabled);
    }
}

void CgroupManager::attach_process(pid_t pid) const {
    if (!active_) {
        throw std::runtime_error("контрольная группа cgroup v2 не инициализирована");
    }
    if (pid <= 0) {
        throw std::runtime_error("некорректный PID процесса для записи в cgroup.procs");
    }

    const std::filesystem::path procs_path = cgroup_dir_ / "cgroup.procs";
    const std::string payload = std::to_string(static_cast<long>(pid)) + "\n";
    int write_err = 0;
    if (!write_cgroup_file(procs_path, payload, write_err)) {
        throw std::runtime_error(
            "запись PID в \"" + procs_path.string() + "\": " + std::strerror(write_err)
        );
    }

    if (verbose_) {
        std::cerr << "catbox [info]: процесс PID " << pid << " помещён в "
                  << procs_path.string() << "\n";
    }
}

void CgroupManager::set_memory_limit(std::uint64_t limit_bytes) const {
    if (!active_) {
        throw std::runtime_error("контрольная группа cgroup v2 не инициализирована");
    }

    const std::uint64_t page_size = get_cgroup_page_size();
    if (limit_bytes < page_size) {
        throw std::runtime_error(
            "лимит памяти memory.max должен быть не меньше размера страницы (" +
            std::to_string(page_size) + " байт)"
        );
    }

    require_controller("memory");

    const std::uint64_t aligned_bytes = (limit_bytes / page_size) * page_size;
    if (aligned_bytes != limit_bytes && verbose_) {
        std::cerr << "catbox [info]: лимит memory.max выровнен вниз по размеру страницы ("
                  << page_size << " байт): " << limit_bytes << " -> " << aligned_bytes << " байт\n";
    }

    const std::filesystem::path memory_max_path = cgroup_dir_ / "memory.max";
    const std::string payload = std::to_string(aligned_bytes) + "\n";
    int write_err = 0;
    if (!write_cgroup_file(memory_max_path, payload, write_err)) {
        throw std::runtime_error(
            "запись лимита в \"" + memory_max_path.string() + "\": " + std::strerror(write_err)
        );
    }

    if (verbose_) {
        std::cerr << "catbox [info]: установлен лимит памяти memory.max=" << aligned_bytes
                  << " байт (" << memory_max_path.string() << ")\n";
    }

    const std::filesystem::path memory_swap_max_path = cgroup_dir_ / "memory.swap.max";
    int swap_err = 0;
    if (write_cgroup_file(memory_swap_max_path, "0\n", swap_err)) {
        if (verbose_) {
            std::cerr << "catbox [info]: отключён swap memory.swap.max=0 ("
                      << memory_swap_max_path.string() << ")\n";
        }
    } else if (swap_err != ENOENT && verbose_) {
        std::cerr << "catbox [warn]: запись лимита в \"" << memory_swap_max_path.string()
                  << "\": " << std::strerror(swap_err) << "\n";
    }
}

void CgroupManager::set_cpu_limit(std::uint64_t quota_us, std::uint64_t period_us) const {
    if (!active_) {
        throw std::runtime_error("контрольная группа cgroup v2 не инициализирована");
    }
    if (quota_us < 1000U) {
        throw std::runtime_error("квота CPU в cpu.max должна быть не меньше 1000 мкс");
    }
    if (period_us < 1000U || period_us > 1000000U) {
        throw std::runtime_error("период CPU в cpu.max должен находиться в диапазоне 1000..1000000 мкс");
    }

    require_controller("cpu");

    const std::filesystem::path cpu_max_path = cgroup_dir_ / "cpu.max";
    const std::string payload = std::to_string(quota_us) + " " + std::to_string(period_us) + "\n";
    int write_err = 0;
    if (!write_cgroup_file(cpu_max_path, payload, write_err)) {
        throw std::runtime_error(
            "запись лимита в \"" + cpu_max_path.string() + "\": " + std::strerror(write_err)
        );
    }

    if (verbose_) {
        std::cerr << "catbox [info]: установлен лимит CPU cpu.max=" << quota_us << " " << period_us
                  << " мкс (" << cpu_max_path.string() << ")\n";
    }
}

void CgroupManager::set_pids_limit(std::uint64_t max_pids) const {
    if (!active_) {
        throw std::runtime_error("контрольная группа cgroup v2 не инициализирована");
    }
    if (max_pids == 0 || max_pids > 4194304U) {
        throw std::runtime_error("лимит процессов pids.max должен находиться в диапазоне 1..4194304");
    }

    require_controller("pids");

    const std::filesystem::path pids_max_path = cgroup_dir_ / "pids.max";
    const std::string payload = std::to_string(max_pids) + "\n";
    int write_err = 0;
    if (!write_cgroup_file(pids_max_path, payload, write_err)) {
        throw std::runtime_error(
            "запись лимита в \"" + pids_max_path.string() + "\": " + std::strerror(write_err)
        );
    }

    if (verbose_) {
        std::cerr << "catbox [info]: установлен лимит процессов pids.max=" << max_pids
                  << " (" << pids_max_path.string() << ")\n";
    }
}

bool CgroupManager::has_controller(std::string_view controller) const noexcept {
    return contains_controller(controllers_, controller);
}

void CgroupManager::require_controller(std::string_view controller) const {
    if (!has_controller(controller)) {
        throw std::runtime_error(
            "контроллер cgroup v2 '" + std::string(controller) + "' недоступен в " + cgroup_dir_.string()
        );
    }
}

const std::vector<std::string>& CgroupManager::controllers() const noexcept {
    return controllers_;
}

CgroupControllerStatus CgroupManager::controller_status() const noexcept {
    CgroupControllerStatus status;
    status.memory = has_controller("memory");
    status.cpu = has_controller("cpu");
    status.pids = has_controller("pids");
    return status;
}

CgroupMetrics CgroupManager::collect_metrics() const {
    if (!active_) {
        throw std::runtime_error("контрольная группа cgroup v2 не инициализирована");
    }
    return collect_cgroup_metrics(cgroup_dir_, verbose_);
}

const std::filesystem::path& CgroupManager::path() const noexcept {
    return cgroup_dir_;
}

void CgroupManager::cleanup() noexcept {
    if (!active_) {
        return;
    }

    bool removed = false;
    int last_errno = 0;

    for (int attempt = 0; attempt < 66; ++attempt) {
        if (::rmdir(cgroup_dir_.c_str()) == 0) {
            removed = true;
            break;
        }
        last_errno = errno;
        if (last_errno == ENOENT) {
            removed = true;
            break;
        }
        if (last_errno != EBUSY) {
            break;
        }
        long wait_ns = 2000000L;
        if (attempt < 4) {
            wait_ns = 50000L;
        } else if (attempt < 8) {
            wait_ns = 200000L;
        } else if (attempt < 16) {
            wait_ns = 500000L;
        }
        const struct timespec delay{0, wait_ns};
        ::nanosleep(&delay, nullptr);
    }

    try {
        if (!removed) {
            std::cerr << "catbox [warn]: rmdir(\"" << cgroup_dir_.c_str() << "\"): "
                      << std::strerror(last_errno) << "\n";
        } else if (verbose_) {
            std::cerr << "catbox [info]: удалена контрольная группа cgroup v2: "
                      << cgroup_dir_.c_str() << "\n";
        }
    } catch (...) {
    }

    active_ = false;
}

}
