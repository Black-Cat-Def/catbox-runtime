#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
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

std::optional<std::uint64_t> parse_cgroup_uint64(std::string_view raw_content);
std::optional<CpuStatMetrics> parse_cpu_stat(std::string_view raw_content);
CgroupMetrics collect_cgroup_metrics(const std::filesystem::path& cgroup_dir, bool verbose = false);

}
