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

struct ContainerConfig {
    std::string rootfs_path;
    std::string hostname = "catbox";
    std::string container_id;
    std::optional<std::uint64_t> memory_limit_bytes;
    std::optional<CpuLimit> cpu_limit;
    std::optional<std::uint64_t> pids_limit;
    std::vector<std::string> command;
    bool verbose = false;
    bool new_session = false;
};

}
