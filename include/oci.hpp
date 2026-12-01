#pragma once

#include "container.hpp"
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace catbox {

inline constexpr std::string_view kOciSpecVersion = "1.0.2";

struct OciUser {
    std::uint32_t uid = 0;
    std::uint32_t gid = 0;
};

struct OciCapabilities {
    std::vector<std::string> bounding;
    std::vector<std::string> effective;
    std::vector<std::string> inheritable;
    std::vector<std::string> permitted;
    std::vector<std::string> ambient;
};

struct OciProcess {
    bool terminal = false;
    OciUser user;
    std::vector<std::string> args;
    std::vector<std::string> env;
    std::string cwd = "/";
    std::optional<OciCapabilities> capabilities;
    bool no_new_privileges = true;
};

struct OciRoot {
    std::string path = "rootfs";
    bool readonly = false;
};

struct OciMount {
    std::string destination;
    std::string type;
    std::string source;
    std::vector<std::string> options;
};

struct OciNamespace {
    std::string type;
    std::string path;
};

struct OciMemoryResources {
    std::optional<std::uint64_t> limit;
};

struct OciCpuResources {
    std::optional<std::uint64_t> quota;
    std::optional<std::uint64_t> period;
};

struct OciPidsResources {
    std::optional<std::uint64_t> limit;
};

struct OciLinuxResources {
    std::optional<OciMemoryResources> memory;
    std::optional<OciCpuResources> cpu;
    std::optional<OciPidsResources> pids;
};

struct OciLinux {
    std::vector<OciNamespace> namespaces;
    std::optional<OciLinuxResources> resources;
    std::string cgroups_path;
};

struct OciSpec {
    std::string oci_version = std::string(kOciSpecVersion);
    OciProcess process;
    OciRoot root;
    std::string hostname = "catbox";
    std::vector<OciMount> mounts;
    OciLinux linux_config;
};

OciSpec default_oci_spec();
std::string serialize_oci_spec(const OciSpec& spec, int indent = 2);
OciSpec parse_oci_spec(std::string_view json_text);
OciSpec load_oci_spec_file(const std::filesystem::path& file_path);
void save_oci_spec_file(const std::filesystem::path& file_path, const OciSpec& spec, bool overwrite = false);
ContainerConfig container_config_from_oci_spec(const OciSpec& spec, const std::filesystem::path& bundle_dir);
ContainerConfig load_oci_bundle(const std::filesystem::path& bundle_dir);

}
