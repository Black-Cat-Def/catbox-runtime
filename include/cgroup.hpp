#pragma once

#include "telemetry.hpp"
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <sys/types.h>
#include <vector>

namespace catbox {

struct CgroupControllerStatus {
    bool memory = false;
    bool cpu = false;
    bool pids = false;
};

bool is_valid_container_id(std::string_view id);
std::vector<std::string> parse_cgroup_controllers(std::string_view raw_content);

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
    void set_memory_limit(std::uint64_t limit_bytes) const;
    void set_cpu_limit(std::uint64_t quota_us, std::uint64_t period_us = 100000U) const;
    void set_pids_limit(std::uint64_t max_pids) const;
    bool has_controller(std::string_view controller) const noexcept;
    void require_controller(std::string_view controller) const;
    const std::vector<std::string>& controllers() const noexcept;
    CgroupControllerStatus controller_status() const noexcept;
    CgroupMetrics collect_metrics() const;
    const std::filesystem::path& path() const noexcept;

private:
    void delegate_controllers(const std::filesystem::path& mount_root, bool verify_cgroup2_fs);
    void cleanup() noexcept;

    std::filesystem::path parent_dir_;
    std::filesystem::path cgroup_dir_;
    std::vector<std::string> controllers_;
    bool verbose_ = false;
    bool active_ = false;
};

}
