#pragma once

#include "container.hpp"
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

namespace catbox {

struct CpuStatMetrics {
    std::optional<std::uint64_t> usage_usec;
    std::optional<std::uint64_t> user_usec;
    std::optional<std::uint64_t> system_usec;
    std::optional<std::uint64_t> nr_periods;
    std::optional<std::uint64_t> nr_throttled;
    std::optional<std::uint64_t> throttled_usec;

    bool has_any() const noexcept;
};

struct CgroupMetrics {
    std::optional<CpuStatMetrics> cpu;
    std::optional<std::uint64_t> memory_current_bytes;
    std::optional<std::uint64_t> memory_peak_bytes;
    std::optional<std::uint64_t> pids_current;
    std::optional<std::uint64_t> pids_peak;

    bool has_any() const noexcept;
};

struct ContainerRunStats {
    std::string container_id;
    int exit_code = 0;
    std::optional<int> term_signal;
    std::uint64_t wall_time_usec = 0;
    std::optional<std::uint64_t> memory_limit_bytes;
    std::optional<CpuLimit> cpu_limit;
    std::optional<std::uint64_t> pids_limit;
    CgroupMetrics metrics;
};

std::optional<std::uint64_t> parse_cgroup_uint64(std::string_view raw_content);
std::optional<CpuStatMetrics> parse_cpu_stat(std::string_view raw_content);
CgroupMetrics collect_cgroup_metrics(const std::filesystem::path& cgroup_dir, bool verbose = false);
std::string format_bytes(std::uint64_t bytes);
std::string format_duration_usec(std::uint64_t usec);
std::string format_container_stats_text(const ContainerRunStats& stats);
std::string format_container_stats_json(const ContainerRunStats& stats, int indent = 2);

}
