#pragma once

#include "container.hpp"
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace catbox {

bool has_libcap_support() noexcept;
std::optional<int> parse_capability_name(std::string_view name);
std::string capability_value_to_name(int cap_value);
std::vector<std::string> all_known_capabilities();
std::vector<std::string> default_container_capabilities();
OciCapabilities default_oci_capabilities();
OciCapabilities resolve_capability_sets(
    const std::optional<OciCapabilities>& base_caps,
    const std::vector<std::string>& cap_drop,
    const std::vector<std::string>& cap_add
);
void validate_capability_sets(const OciCapabilities& caps);
void apply_capabilities(const OciCapabilities& caps, bool verbose = false);
void apply_capabilities_and_user(
    const OciCapabilities& caps,
    std::uint32_t uid,
    std::uint32_t gid,
    bool verbose = false
);

}
