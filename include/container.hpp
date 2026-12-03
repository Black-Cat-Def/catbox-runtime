#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace catbox {

struct CpuLimit {
    std::uint64_t quota_us = 0;
    std::uint64_t period_us = 100000U;
};

struct OciCapabilities {
    std::vector<std::string> bounding;
    std::vector<std::string> effective;
    std::vector<std::string> inheritable;
    std::vector<std::string> permitted;
    std::vector<std::string> ambient;
};

enum class StatsOutputMode {
    None,
    Text,
    Json
};

struct ContainerConfig {
    std::string rootfs_path;
    std::string hostname = "catbox";
    std::string container_id;
    std::optional<std::uint64_t> memory_limit_bytes;
    std::optional<CpuLimit> cpu_limit;
    std::optional<std::uint64_t> pids_limit;
    std::vector<std::string> command;
    std::vector<std::string> env;
    std::string working_dir = "/";
    std::uint32_t uid = 0;
    std::uint32_t gid = 0;
    bool readonly_rootfs = false;
    std::optional<OciCapabilities> capabilities;
    bool no_new_privileges = true;
    bool verbose = false;
    bool new_session = false;
    StatsOutputMode stats_mode = StatsOutputMode::None;
};

}
