#pragma once

#include "container.hpp"
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace catbox {

enum class ParseStatus {
    Ok,
    HelpRequested,
    Error
};

struct ParseResult {
    ParseStatus status = ParseStatus::Error;
    std::optional<ContainerConfig> config;
};

struct SpecOptions {
    std::filesystem::path output_path = "config.json";
    std::string rootfs_path = "rootfs";
    std::string hostname = "catbox";
    bool force = false;
};

struct SpecParseResult {
    ParseStatus status = ParseStatus::Error;
    std::optional<SpecOptions> options;
};

struct UserSpec {
    std::uint32_t uid = 0;
    std::uint32_t gid = 0;
};

void print_help();
void print_run_help();
void print_spec_help();
void print_version();
bool has_root_privileges();
bool is_valid_hostname(std::string_view hostname);
std::optional<UserSpec> parse_user_spec(std::string_view text);
std::optional<std::uint64_t> parse_memory_limit(std::string_view text);
std::optional<CpuLimit> parse_cpu_limit(std::string_view text);
std::optional<std::uint64_t> parse_pids_limit(std::string_view text);
std::optional<NetworkMode> parse_network_mode(std::string_view text) noexcept;
std::optional<OciRlimit> parse_rlimit_spec(std::string_view text);
ParseResult parse_run_args(const std::vector<std::string_view>& args);
SpecParseResult parse_spec_args(const std::vector<std::string_view>& args);

}
