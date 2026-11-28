#include "cgroup.hpp"

#include <cerrno>
#include <cstddef>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <iostream>
#include <linux/magic.h>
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
    if (::mkdir(parent_dir_.c_str(), 0755U) < 0 && errno != EEXIST) {
        throw std::runtime_error(
            "mkdir(\"" + parent_dir_.string() + "\"): " + std::strerror(errno)
        );
    }

    cgroup_dir_ = parent_dir_ / std::string(container_id);
    if (::mkdir(cgroup_dir_.c_str(), 0755U) < 0) {
        throw std::runtime_error(
            "mkdir(\"" + cgroup_dir_.string() + "\"): " + std::strerror(errno)
        );
    }

    active_ = true;

    if (verbose_) {
        std::cerr << "catbox [info]: создана контрольная группа cgroup v2: "
                  << cgroup_dir_.string() << "\n";
    }
}

CgroupManager::~CgroupManager() {
    cleanup();
}

CgroupManager::CgroupManager(CgroupManager&& other) noexcept
    : parent_dir_(std::move(other.parent_dir_)),
      cgroup_dir_(std::move(other.cgroup_dir_)),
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
        verbose_ = other.verbose_;
        active_ = other.active_;
        other.active_ = false;
        other.verbose_ = false;
    }
    return *this;
}

void CgroupManager::attach_process(pid_t pid) const {
    if (!active_) {
        throw std::runtime_error("контрольная группа cgroup v2 не инициализирована");
    }
    if (pid <= 0) {
        throw std::runtime_error("некорректный PID процесса для записи в cgroup.procs");
    }

    const std::filesystem::path procs_path = cgroup_dir_ / "cgroup.procs";
    const int fd = ::open(procs_path.c_str(), O_WRONLY | O_CLOEXEC);
    if (fd < 0) {
        throw std::runtime_error(
            "open(\"" + procs_path.string() + "\", O_WRONLY | O_CLOEXEC): " + std::strerror(errno)
        );
    }

    const std::string payload = std::to_string(static_cast<long>(pid)) + "\n";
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
            const int saved_errno = errno;
            ::close(fd);
            throw std::runtime_error(
                "write(\"" + procs_path.string() + "\"): " + std::strerror(saved_errno)
            );
        }
        if (n == 0) {
            ::close(fd);
            throw std::runtime_error(
                "write(\"" + procs_path.string() + "\"): нулевой возврат при записи PID"
            );
        }
        written_total += static_cast<std::size_t>(n);
    }

    if (::close(fd) < 0) {
        throw std::runtime_error(
            "close(\"" + procs_path.string() + "\"): " + std::strerror(errno)
        );
    }

    if (verbose_) {
        std::cerr << "catbox [info]: процесс PID " << pid << " помещён в "
                  << procs_path.string() << "\n";
    }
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
    const struct timespec delay{0, 1000000L};

    for (int attempt = 0; attempt < 10; ++attempt) {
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
        ::nanosleep(&delay, nullptr);
    }

    if (!removed) {
        std::cerr << "catbox [warn]: rmdir(\"" << cgroup_dir_.string() << "\"): "
                  << std::strerror(last_errno) << "\n";
    } else if (verbose_) {
        std::cerr << "catbox [info]: удалена контрольная группа cgroup v2: "
                  << cgroup_dir_.string() << "\n";
    }

    (void)::rmdir(parent_dir_.c_str());
    active_ = false;
}

}
