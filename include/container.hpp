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

struct OciRlimit {
    std::string type;
    std::uint64_t hard = 0;
    std::uint64_t soft = 0;
};

struct OciSeccompArg {
    std::uint32_t index = 0;
    std::uint64_t value = 0;
    std::uint64_t value_two = 0;
    std::string op;
};

struct OciSeccompSyscall {
    std::vector<std::string> names;
    std::string action;
    std::optional<std::uint32_t> errno_ret;
    std::vector<OciSeccompArg> args;
};

struct OciSeccomp {
    std::string default_action;
    std::optional<std::uint32_t> default_errno_ret;
    std::vector<std::string> architectures;
    std::vector<OciSeccompSyscall> syscalls;
};

enum class NetworkMode {
    None,
    Host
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
    NetworkMode network_mode = NetworkMode::Host;
    bool mount_dev_shm = true;
    std::uint64_t shm_size_bytes = 64ULL * 1024ULL * 1024ULL;
    std::vector<OciRlimit> rlimits;
    std::vector<std::string> masked_paths;
    std::vector<std::string> readonly_paths;
    std::optional<OciSeccomp> seccomp;
    bool verbose = false;
    bool new_session = false;
    StatsOutputMode stats_mode = StatsOutputMode::None;
};

}
