#pragma once

#include "container.hpp"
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
ParseResult parse_run_args(const std::vector<std::string_view>& args);

} // namespace catbox
