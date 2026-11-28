#pragma once

#include <filesystem>
#include <string>
#include <string_view>
#include <sys/types.h>

namespace catbox {

bool is_valid_container_id(std::string_view id);

class CgroupManager {
public:
    CgroupManager(
        std::string_view container_id,
        bool verbose = false,
        const std::filesystem::path& mount_root = "/sys/fs/cgroup",
        bool verify_cgroup2_fs = true
    );
    ~CgroupManager();

    CgroupManager(const CgroupManager&) = delete;
    CgroupManager& operator=(const CgroupManager&) = delete;
    CgroupManager(CgroupManager&& other) noexcept;
    CgroupManager& operator=(CgroupManager&& other) noexcept;

    void attach_process(pid_t pid) const;
    const std::filesystem::path& path() const noexcept;

private:
    void cleanup() noexcept;

    std::filesystem::path parent_dir_;
    std::filesystem::path cgroup_dir_;
    bool verbose_ = false;
    bool active_ = false;
};

}
