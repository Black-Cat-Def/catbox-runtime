#pragma once

#include "container.hpp"
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace catbox {

struct SeccompFilterInstruction {
    std::uint16_t code = 0;
    std::uint8_t jt = 0;
    std::uint8_t jf = 0;
    std::uint32_t k = 0;
};

std::uint32_t host_seccomp_audit_arch() noexcept;
std::string_view host_oci_seccomp_arch() noexcept;
bool is_valid_seccomp_action(std::string_view action) noexcept;
bool is_valid_seccomp_arch(std::string_view arch) noexcept;
bool is_valid_seccomp_op(std::string_view op) noexcept;
bool is_valid_syscall_name_format(std::string_view name) noexcept;
std::optional<int> resolve_syscall_number(std::string_view name) noexcept;
OciSeccomp default_seccomp_profile();
void validate_seccomp_profile(const OciSeccomp& profile);
OciSeccomp parse_oci_seccomp_json(std::string_view json_text);
OciSeccomp parse_seccomp_profile_json(std::string_view json_text);
OciSeccomp load_seccomp_profile_file(const std::filesystem::path& file_path);
std::vector<SeccompFilterInstruction> compile_seccomp_bpf(const OciSeccomp& profile);
std::uint32_t evaluate_seccomp_bpf(
    const std::vector<SeccompFilterInstruction>& program,
    int syscall_nr,
    std::uint32_t arch,
    const std::uint64_t args[6]
);
void install_seccomp_bpf(
    const std::vector<SeccompFilterInstruction>& program,
    std::string_view default_action,
    bool verbose = false
);
void apply_seccomp_profile(const OciSeccomp& profile, bool verbose = false);

}
