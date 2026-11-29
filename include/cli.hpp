#pragma once

#include "container.hpp"
#include <cstdint>
#include <optional>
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

void print_help();
void print_run_help();
void print_version();
bool has_root_privileges();
bool is_valid_hostname(std::string_view hostname);
std::optional<std::uint64_t> parse_memory_limit(std::string_view text);
std::optional<CpuLimit> parse_cpu_limit(std::string_view text);
std::optional<std::uint64_t> parse_pids_limit(std::string_view text);
ParseResult parse_run_args(const std::vector<std::string_view>& args);

}
