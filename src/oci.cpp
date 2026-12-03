#include "oci.hpp"
#include "capabilities.hpp"
#include "cgroup.hpp"
#include "cli.hpp"

#include <cstdint>
#include <fstream>
#include <iterator>
#include <limits>
#include <nlohmann/json.hpp>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace catbox {

namespace {

bool is_ascii_digit(char ch) noexcept {
    return ch >= '0' && ch <= '9';
}

bool is_valid_oci_version(std::string_view version) {
    if (version.size() < 5 || version[0] != '1' || version[1] != '.') {
        return false;
    }

    std::size_t pos = 2;
    const std::size_t minor_start = pos;
    while (pos < version.size() && is_ascii_digit(version[pos])) {
        ++pos;
    }
    if (pos == minor_start || pos >= version.size() || version[pos] != '.') {
        return false;
    }

    ++pos;
    const std::size_t patch_start = pos;
    while (pos < version.size() && is_ascii_digit(version[pos])) {
        ++pos;
    }
    if (pos == patch_start) {
        return false;
    }

    if (pos == version.size()) {
        return true;
    }

    if (version[pos] != '-' || pos + 1 >= version.size()) {
        return false;
    }

    for (std::size_t idx = pos + 1; idx < version.size(); ++idx) {
        const unsigned char ch = static_cast<unsigned char>(version[idx]);
        if (ch <= 0x20 || ch == 0x7F) {
            return false;
        }
    }
    return true;
}

bool contains_nul(std::string_view text) noexcept {
    return text.find('\0') != std::string_view::npos;
}

bool is_valid_env_entry(std::string_view entry) {
    if (contains_nul(entry)) {
        return false;
    }
    const std::size_t eq_pos = entry.find('=');
    return eq_pos != std::string_view::npos && eq_pos > 0;
}

bool is_valid_linux_namespace_type(std::string_view ns_type) {
    return ns_type == "pid" ||
           ns_type == "network" ||
           ns_type == "mount" ||
           ns_type == "ipc" ||
           ns_type == "uts" ||
           ns_type == "user" ||
           ns_type == "cgroup" ||
           ns_type == "time";
}

void validate_oci_spec(const OciSpec& spec) {
    if (!is_valid_oci_version(spec.oci_version)) {
        throw std::runtime_error(
            "catbox: неподдерживаемая или некорректная версия OCI '" + spec.oci_version +
            "' (ожидается формат 1.<minor>.<patch>)"
        );
    }

    if (!is_valid_hostname(spec.hostname) || contains_nul(spec.hostname)) {
        throw std::runtime_error(
            "catbox: недопустимое имя хоста в OCI-спецификации: '" + spec.hostname + "'"
        );
    }

    if (spec.root.path.empty() || contains_nul(spec.root.path)) {
        throw std::runtime_error("catbox: поле root.path в OCI-спецификации некорректно или пусто");
    }

    if (spec.process.args.empty()) {
        throw std::runtime_error("catbox: поле process.args в OCI-спецификации не может быть пустым");
    }

    for (const std::string& arg : spec.process.args) {
        if (contains_nul(arg)) {
            throw std::runtime_error("catbox: аргумент в process.args содержит нулевой байт");
        }
    }

    if (spec.process.args[0].empty()) {
        throw std::runtime_error("catbox: process.args[0] в OCI-спецификации не может быть пустой строкой");
    }

    if (spec.process.cwd.empty() || spec.process.cwd.front() != '/' || contains_nul(spec.process.cwd)) {
        throw std::runtime_error(
            "catbox: поле process.cwd в OCI-спецификации должно быть абсолютным путём ('" +
            spec.process.cwd + "')"
        );
    }

    for (const std::string& env_entry : spec.process.env) {
        if (!is_valid_env_entry(env_entry)) {
            throw std::runtime_error(
                "catbox: некорректная переменная окружения в process.env: '" + env_entry +
                "' (ожидается NAME=VALUE)"
            );
        }
    }

    if (spec.process.capabilities.has_value()) {
        validate_capability_sets(*spec.process.capabilities);
    }

    for (const OciMount& mount_entry : spec.mounts) {
        if (mount_entry.destination.empty() ||
            mount_entry.destination.front() != '/' ||
            contains_nul(mount_entry.destination) ||
            contains_nul(mount_entry.type) ||
            contains_nul(mount_entry.source)) {
            throw std::runtime_error(
                "catbox: поле mounts[] в OCI-спецификации некорректно ('" +
                mount_entry.destination + "')"
            );
        }
        for (const std::string& opt : mount_entry.options) {
            if (contains_nul(opt)) {
                throw std::runtime_error("catbox: параметр mounts[].options содержит нулевой байт");
            }
        }
    }

    if (contains_nul(spec.linux_config.cgroups_path)) {
        throw std::runtime_error("catbox: поле linux.cgroupsPath содержит нулевой байт");
    }

    for (const OciNamespace& ns_entry : spec.linux_config.namespaces) {
        if (contains_nul(ns_entry.type) ||
            contains_nul(ns_entry.path) ||
            !is_valid_linux_namespace_type(ns_entry.type)) {
            throw std::runtime_error(
                "catbox: неизвестный тип пространства имён в linux.namespaces: '" +
                ns_entry.type + "'"
            );
        }
    }

    if (spec.linux_config.resources.has_value()) {
        const OciLinuxResources& res = *spec.linux_config.resources;
        if (res.memory.has_value() && res.memory->limit.has_value()) {
            if (*res.memory->limit < 4096U) {
                throw std::runtime_error(
                    "catbox: linux.resources.memory.limit должен быть >= 4096 байт"
                );
            }
        }
        if (res.cpu.has_value()) {
            if (res.cpu->quota.has_value() && *res.cpu->quota < 1000U) {
                throw std::runtime_error(
                    "catbox: linux.resources.cpu.quota должен быть >= 1000 мкс"
                );
            }
            if (res.cpu->period.has_value() &&
                (*res.cpu->period < 1000U || *res.cpu->period > 1000000U)) {
                throw std::runtime_error(
                    "catbox: linux.resources.cpu.period должен быть в диапазоне 1000..1000000 мкс"
                );
            }
        }
        if (res.pids.has_value() && res.pids->limit.has_value()) {
            if (*res.pids->limit == 0U || *res.pids->limit > 4194304U) {
                throw std::runtime_error(
                    "catbox: linux.resources.pids.limit должен быть в диапазоне 1..4194304"
                );
            }
        }
    }
}

std::string read_required_string(const nlohmann::json& obj, const char* key, std::string_view context) {
    if (!obj.contains(key)) {
        throw std::runtime_error(
            "catbox: в " + std::string(context) + " отсутствует обязательное поле '" + key + "'"
        );
    }
    const nlohmann::json& value = obj.at(key);
    if (!value.is_string()) {
        throw std::runtime_error(
            "catbox: поле '" + std::string(context) + "." + key + "' должно быть строкой"
        );
    }
    return value.get<std::string>();
}

std::string read_optional_string(
    const nlohmann::json& obj,
    const char* key,
    std::string_view default_value,
    std::string_view context
) {
    if (!obj.contains(key)) {
        return std::string(default_value);
    }
    const nlohmann::json& value = obj.at(key);
    if (!value.is_string()) {
        throw std::runtime_error(
            "catbox: поле '" + std::string(context) + "." + key + "' должно быть строкой"
        );
    }
    return value.get<std::string>();
}

bool read_optional_bool(
    const nlohmann::json& obj,
    const char* key,
    bool default_value,
    std::string_view context
) {
    if (!obj.contains(key)) {
        return default_value;
    }
    const nlohmann::json& value = obj.at(key);
    if (!value.is_boolean()) {
        throw std::runtime_error(
            "catbox: поле '" + std::string(context) + "." + key + "' должно быть логическим значением"
        );
    }
    return value.get<bool>();
}

std::uint32_t read_optional_u32(
    const nlohmann::json& obj,
    const char* key,
    std::uint32_t default_value,
    std::string_view context
) {
    if (!obj.contains(key)) {
        return default_value;
    }
    const nlohmann::json& value = obj.at(key);
    if (!value.is_number_unsigned()) {
        throw std::runtime_error(
            "catbox: поле '" + std::string(context) + "." + key + "' должно быть неотрицательным целым числом"
        );
    }
    const std::uint64_t raw = value.get<std::uint64_t>();
    if (raw > static_cast<std::uint64_t>(std::numeric_limits<std::uint32_t>::max())) {
        throw std::runtime_error(
            "catbox: значение '" + std::string(context) + "." + key + "' выходит за пределы uint32"
        );
    }
    return static_cast<std::uint32_t>(raw);
}

std::vector<std::string> read_string_array(
    const nlohmann::json& arr,
    std::string_view field_name
) {
    if (!arr.is_array()) {
        throw std::runtime_error(
            "catbox: поле '" + std::string(field_name) + "' должно быть массивом строк"
        );
    }
    std::vector<std::string> result;
    result.reserve(arr.size());
    for (const nlohmann::json& item : arr) {
        if (!item.is_string()) {
            throw std::runtime_error(
                "catbox: все элементы массива '" + std::string(field_name) + "' должны быть строками"
            );
        }
        result.push_back(item.get<std::string>());
    }
    return result;
}

std::optional<std::uint64_t> parse_unlimited_or_u64(
    const nlohmann::json& obj,
    const char* key,
    std::string_view context
) {
    const nlohmann::json& value = obj.at(key);
    if (value.is_number_unsigned()) {
        return value.get<std::uint64_t>();
    }
    if (value.is_number_integer()) {
        const std::int64_t signed_val = value.get<std::int64_t>();
        if (signed_val == -1) {
            return std::nullopt;
        }
        if (signed_val < -1) {
            throw std::runtime_error(
                "catbox: поле '" + std::string(context) + "." + key + "' не может быть меньше -1"
            );
        }
        return static_cast<std::uint64_t>(signed_val);
    }
    throw std::runtime_error(
        "catbox: поле '" + std::string(context) + "." + key + "' должно быть целым числом"
    );
}

std::uint64_t parse_strict_u64(
    const nlohmann::json& obj,
    const char* key,
    std::string_view context
) {
    const nlohmann::json& value = obj.at(key);
    if (value.is_number_unsigned()) {
        return value.get<std::uint64_t>();
    }
    if (value.is_number_integer()) {
        const std::int64_t signed_val = value.get<std::int64_t>();
        if (signed_val >= 0) {
            return static_cast<std::uint64_t>(signed_val);
        }
    }
    throw std::runtime_error(
        "catbox: поле '" + std::string(context) + "." + key + "' должно быть неотрицательным целым числом"
    );
}

OciCapabilities parse_capabilities_object(const nlohmann::json& caps_json) {
    if (!caps_json.is_object()) {
        throw std::runtime_error("catbox: поле 'process.capabilities' должно быть JSON-объектом");
    }
    OciCapabilities caps;
    if (caps_json.contains("bounding")) {
        caps.bounding = read_string_array(caps_json.at("bounding"), "process.capabilities.bounding");
    }
    if (caps_json.contains("effective")) {
        caps.effective = read_string_array(caps_json.at("effective"), "process.capabilities.effective");
    }
    if (caps_json.contains("inheritable")) {
        caps.inheritable = read_string_array(caps_json.at("inheritable"), "process.capabilities.inheritable");
    }
    if (caps_json.contains("permitted")) {
        caps.permitted = read_string_array(caps_json.at("permitted"), "process.capabilities.permitted");
    }
    if (caps_json.contains("ambient")) {
        caps.ambient = read_string_array(caps_json.at("ambient"), "process.capabilities.ambient");
    }
    return caps;
}

OciProcess parse_process_object(const nlohmann::json& process_json) {
    if (!process_json.is_object()) {
        throw std::runtime_error("catbox: поле 'process' должно быть JSON-объектом");
    }

    OciProcess process;
    process.terminal = read_optional_bool(process_json, "terminal", false, "process");
    process.no_new_privileges = read_optional_bool(process_json, "noNewPrivileges", false, "process");
    process.cwd = read_optional_string(process_json, "cwd", "/", "process");

    if (process_json.contains("user") && !process_json.at("user").is_null()) {
        const nlohmann::json& user_json = process_json.at("user");
        if (!user_json.is_object()) {
            throw std::runtime_error("catbox: поле 'process.user' должно быть JSON-объектом");
        }
        process.user.uid = read_optional_u32(user_json, "uid", 0U, "process.user");
        process.user.gid = read_optional_u32(user_json, "gid", 0U, "process.user");
    }

    if (!process_json.contains("args")) {
        throw std::runtime_error("catbox: в 'process' отсутствует обязательное поле 'args'");
    }
    process.args = read_string_array(process_json.at("args"), "process.args");

    if (process_json.contains("env")) {
        process.env = read_string_array(process_json.at("env"), "process.env");
    }

    if (process_json.contains("capabilities") && !process_json.at("capabilities").is_null()) {
        process.capabilities = parse_capabilities_object(process_json.at("capabilities"));
    }

    return process;
}

OciRoot parse_root_object(const nlohmann::json& root_json) {
    if (!root_json.is_object()) {
        throw std::runtime_error("catbox: поле 'root' должно быть JSON-объектом");
    }
    OciRoot root;
    root.path = read_required_string(root_json, "path", "root");
    root.readonly = read_optional_bool(root_json, "readonly", false, "root");
    return root;
}

std::vector<OciMount> parse_mounts_array(const nlohmann::json& mounts_json) {
    if (!mounts_json.is_array()) {
        throw std::runtime_error("catbox: поле 'mounts' должно быть массивом");
    }
    std::vector<OciMount> mounts;
    mounts.reserve(mounts_json.size());
    for (const nlohmann::json& entry : mounts_json) {
        if (!entry.is_object()) {
            throw std::runtime_error("catbox: элемент массива 'mounts' должен быть JSON-объектом");
        }
        OciMount m;
        m.destination = read_required_string(entry, "destination", "mounts[]");
        m.type = read_optional_string(entry, "type", "", "mounts[]");
        m.source = read_optional_string(entry, "source", "", "mounts[]");
        if (entry.contains("options")) {
            m.options = read_string_array(entry.at("options"), "mounts[].options");
        }
        mounts.push_back(std::move(m));
    }
    return mounts;
}

OciLinuxResources parse_linux_resources(const nlohmann::json& res_json) {
    if (!res_json.is_object()) {
        throw std::runtime_error("catbox: поле 'linux.resources' должно быть JSON-объектом");
    }

    OciLinuxResources resources;

    if (res_json.contains("memory") && !res_json.at("memory").is_null()) {
        const nlohmann::json& mem_json = res_json.at("memory");
        if (!mem_json.is_object()) {
            throw std::runtime_error("catbox: поле 'linux.resources.memory' должно быть JSON-объектом");
        }
        OciMemoryResources mem;
        if (mem_json.contains("limit")) {
            mem.limit = parse_unlimited_or_u64(mem_json, "limit", "linux.resources.memory");
        }
        resources.memory = mem;
    }

    if (res_json.contains("cpu") && !res_json.at("cpu").is_null()) {
        const nlohmann::json& cpu_json = res_json.at("cpu");
        if (!cpu_json.is_object()) {
            throw std::runtime_error("catbox: поле 'linux.resources.cpu' должно быть JSON-объектом");
        }
        OciCpuResources cpu;
        if (cpu_json.contains("quota")) {
            cpu.quota = parse_unlimited_or_u64(cpu_json, "quota", "linux.resources.cpu");
        }
        if (cpu_json.contains("period")) {
            cpu.period = parse_strict_u64(cpu_json, "period", "linux.resources.cpu");
        }
        resources.cpu = cpu;
    }

    if (res_json.contains("pids") && !res_json.at("pids").is_null()) {
        const nlohmann::json& pids_json = res_json.at("pids");
        if (!pids_json.is_object()) {
            throw std::runtime_error("catbox: поле 'linux.resources.pids' должно быть JSON-объектом");
        }
        OciPidsResources pids;
        if (pids_json.contains("limit")) {
            pids.limit = parse_unlimited_or_u64(pids_json, "limit", "linux.resources.pids");
        }
        resources.pids = pids;
    }

    return resources;
}

OciLinux parse_linux_object(const nlohmann::json& linux_json) {
    if (!linux_json.is_object()) {
        throw std::runtime_error("catbox: поле 'linux' должно быть JSON-объектом");
    }

    OciLinux linux_cfg;
    linux_cfg.cgroups_path = read_optional_string(linux_json, "cgroupsPath", "", "linux");

    if (linux_json.contains("namespaces")) {
        const nlohmann::json& ns_array = linux_json.at("namespaces");
        if (!ns_array.is_array()) {
            throw std::runtime_error("catbox: поле 'linux.namespaces' должно быть массивом");
        }
        linux_cfg.namespaces.reserve(ns_array.size());
        for (const nlohmann::json& ns_entry : ns_array) {
            if (!ns_entry.is_object()) {
                throw std::runtime_error(
                    "catbox: элемент массива 'linux.namespaces' должен быть JSON-объектом"
                );
            }
            OciNamespace ns;
            ns.type = read_required_string(ns_entry, "type", "linux.namespaces[]");
            ns.path = read_optional_string(ns_entry, "path", "", "linux.namespaces[]");
            linux_cfg.namespaces.push_back(std::move(ns));
        }
    }

    if (linux_json.contains("resources") && !linux_json.at("resources").is_null()) {
        linux_cfg.resources = parse_linux_resources(linux_json.at("resources"));
    }

    return linux_cfg;
}

}

OciSpec default_oci_spec() {
    OciSpec spec;
    spec.oci_version = std::string(kOciSpecVersion);
    spec.hostname = "catbox";

    spec.root.path = "rootfs";
    spec.root.readonly = false;

    spec.process.terminal = false;
    spec.process.user = {0U, 0U};
    spec.process.args = {"/bin/sh"};
    spec.process.env = {
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "TERM=xterm",
        "HOME=/root"
    };
    spec.process.cwd = "/";
    spec.process.no_new_privileges = true;

    OciCapabilities caps;
    caps.bounding = {"CAP_AUDIT_WRITE", "CAP_KILL", "CAP_NET_BIND_SERVICE"};
    caps.effective = {"CAP_AUDIT_WRITE", "CAP_KILL", "CAP_NET_BIND_SERVICE"};
    caps.permitted = {"CAP_AUDIT_WRITE", "CAP_KILL", "CAP_NET_BIND_SERVICE"};
    spec.process.capabilities = std::move(caps);

    spec.mounts = {
        {"/proc", "proc", "proc", {"nosuid", "noexec", "nodev"}},
        {"/dev", "tmpfs", "tmpfs", {"nosuid", "strictatime", "mode=755", "size=65536k"}}
    };

    spec.linux_config.namespaces = {
        {"pid", ""},
        {"mount", ""},
        {"uts", ""},
        {"ipc", ""}
    };

    return spec;
}

std::string serialize_oci_spec(const OciSpec& spec, int indent) {
    if (indent < -1) {
        throw std::runtime_error("catbox: недопустимый отступ сериализации JSON");
    }

    validate_oci_spec(spec);

    nlohmann::json process_json = {
        {"terminal", spec.process.terminal},
        {"user", {
            {"uid", spec.process.user.uid},
            {"gid", spec.process.user.gid}
        }},
        {"args", spec.process.args},
        {"env", spec.process.env},
        {"cwd", spec.process.cwd},
        {"noNewPrivileges", spec.process.no_new_privileges}
    };

    if (spec.process.capabilities.has_value()) {
        const OciCapabilities& caps = *spec.process.capabilities;
        process_json["capabilities"] = {
            {"bounding", caps.bounding},
            {"effective", caps.effective},
            {"inheritable", caps.inheritable},
            {"permitted", caps.permitted},
            {"ambient", caps.ambient}
        };
    }

    nlohmann::json mounts_json = nlohmann::json::array();
    for (const OciMount& mount_entry : spec.mounts) {
        nlohmann::json item = {
            {"destination", mount_entry.destination},
            {"type", mount_entry.type},
            {"source", mount_entry.source}
        };
        if (!mount_entry.options.empty()) {
            item["options"] = mount_entry.options;
        }
        mounts_json.push_back(std::move(item));
    }

    nlohmann::json namespaces_json = nlohmann::json::array();
    for (const OciNamespace& ns_entry : spec.linux_config.namespaces) {
        nlohmann::json item = {
            {"type", ns_entry.type}
        };
        if (!ns_entry.path.empty()) {
            item["path"] = ns_entry.path;
        }
        namespaces_json.push_back(std::move(item));
    }

    nlohmann::json linux_json = {
        {"namespaces", std::move(namespaces_json)}
    };

    if (!spec.linux_config.cgroups_path.empty()) {
        linux_json["cgroupsPath"] = spec.linux_config.cgroups_path;
    }

    if (spec.linux_config.resources.has_value()) {
        const OciLinuxResources& res = *spec.linux_config.resources;
        nlohmann::json resources_json = nlohmann::json::object();

        if (res.memory.has_value() && res.memory->limit.has_value()) {
            resources_json["memory"] = {
                {"limit", *res.memory->limit}
            };
        }

        if (res.cpu.has_value() && (res.cpu->quota.has_value() || res.cpu->period.has_value())) {
            nlohmann::json cpu_json = nlohmann::json::object();
            if (res.cpu->quota.has_value()) {
                cpu_json["quota"] = *res.cpu->quota;
            }
            if (res.cpu->period.has_value()) {
                cpu_json["period"] = *res.cpu->period;
            }
            resources_json["cpu"] = std::move(cpu_json);
        }

        if (res.pids.has_value() && res.pids->limit.has_value()) {
            resources_json["pids"] = {
                {"limit", *res.pids->limit}
            };
        }

        if (!resources_json.empty()) {
            linux_json["resources"] = std::move(resources_json);
        }
    }

    const nlohmann::json root_json = {
        {"ociVersion", spec.oci_version},
        {"process", std::move(process_json)},
        {"root", {
            {"path", spec.root.path},
            {"readonly", spec.root.readonly}
        }},
        {"hostname", spec.hostname},
        {"mounts", std::move(mounts_json)},
        {"linux", std::move(linux_json)}
    };

    return root_json.dump(indent);
}

OciSpec parse_oci_spec(std::string_view json_text) {
    nlohmann::json doc;
    try {
        doc = nlohmann::json::parse(json_text.begin(), json_text.end());
    } catch (const nlohmann::json::exception& e) {
        throw std::runtime_error(
            std::string("catbox: ошибка разбора JSON OCI-спецификации: ") + e.what()
        );
    }

    if (!doc.is_object()) {
        throw std::runtime_error("catbox: корень OCI-спецификации должен быть JSON-объектом");
    }

    OciSpec spec;
    spec.oci_version = read_required_string(doc, "ociVersion", "config");
    spec.hostname = read_optional_string(doc, "hostname", "catbox", "config");

    if (!doc.contains("process")) {
        throw std::runtime_error("catbox: в OCI-спецификации отсутствует обязательная секция 'process'");
    }
    spec.process = parse_process_object(doc.at("process"));

    if (!doc.contains("root")) {
        throw std::runtime_error("catbox: в OCI-спецификации отсутствует обязательная секция 'root'");
    }
    spec.root = parse_root_object(doc.at("root"));

    if (doc.contains("mounts")) {
        spec.mounts = parse_mounts_array(doc.at("mounts"));
    }

    if (doc.contains("linux") && !doc.at("linux").is_null()) {
        spec.linux_config = parse_linux_object(doc.at("linux"));
    }

    validate_oci_spec(spec);
    return spec;
}

OciSpec load_oci_spec_file(const std::filesystem::path& file_path) {
    if (file_path.empty()) {
        throw std::runtime_error("catbox: путь к файлу OCI-спецификации не может быть пустым");
    }

    std::error_code ec;
    if (!std::filesystem::exists(file_path, ec) || ec) {
        throw std::runtime_error(
            "catbox: файл OCI-спецификации не найден: '" + file_path.string() + "'"
        );
    }

    if (!std::filesystem::is_regular_file(file_path, ec) || ec) {
        throw std::runtime_error(
            "catbox: путь '" + file_path.string() + "' не является обычным файлом"
        );
    }

    std::ifstream in(file_path, std::ios::binary);
    if (!in.is_open()) {
        throw std::runtime_error(
            "catbox: не удалось открыть файл OCI-спецификации '" + file_path.string() + "'"
        );
    }

    const std::string content(
        (std::istreambuf_iterator<char>(in)),
        std::istreambuf_iterator<char>()
    );
    if (in.bad()) {
        throw std::runtime_error(
            "catbox: ошибка чтения файла OCI-спецификации '" + file_path.string() + "'"
        );
    }

    return parse_oci_spec(content);
}

void save_oci_spec_file(const std::filesystem::path& file_path, const OciSpec& spec, bool overwrite) {
    if (file_path.empty()) {
        throw std::runtime_error("catbox: путь для сохранения OCI-спецификации не может быть пустым");
    }

    const std::filesystem::path parent_dir = file_path.parent_path();
    if (!parent_dir.empty()) {
        std::error_code parent_ec;
        if (!std::filesystem::exists(parent_dir, parent_ec) || parent_ec) {
            throw std::runtime_error(
                "catbox: каталог '" + parent_dir.string() + "' не существует"
            );
        }
        if (!std::filesystem::is_directory(parent_dir, parent_ec) || parent_ec) {
            throw std::runtime_error(
                "catbox: путь '" + parent_dir.string() + "' не является каталогом"
            );
        }
    }

    std::error_code ec;
    const bool exists = std::filesystem::exists(file_path, ec);
    if (ec) {
        throw std::runtime_error(
            "catbox: не удалось проверить путь '" + file_path.string() + "': " + ec.message()
        );
    }

    if (exists && std::filesystem::is_directory(file_path, ec)) {
        throw std::runtime_error(
            "catbox: путь '" + file_path.string() + "' является каталогом"
        );
    }

    if (exists && !overwrite) {
        throw std::runtime_error(
            "catbox: файл '" + file_path.string() + "' уже существует"
        );
    }

    const std::string content = serialize_oci_spec(spec, 2) + "\n";

    std::ofstream out(file_path, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) {
        throw std::runtime_error(
            "catbox: не удалось создать файл OCI-спецификации '" + file_path.string() + "'"
        );
    }

    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    out.flush();
    if (!out.good()) {
        throw std::runtime_error(
            "catbox: ошибка записи файла OCI-спецификации '" + file_path.string() + "'"
        );
    }
}

namespace {

std::string extract_container_id_from_cgroups_path(std::string_view cgroups_path) {
    if (cgroups_path.empty()) {
        return "";
    }

    constexpr std::string_view kSlashCatbox = "/catbox/";
    constexpr std::string_view kCatbox = "catbox/";
    std::string_view candidate = cgroups_path;

    if (candidate.size() >= kSlashCatbox.size() &&
        candidate.substr(0, kSlashCatbox.size()) == kSlashCatbox) {
        candidate.remove_prefix(kSlashCatbox.size());
    } else if (candidate.size() >= kCatbox.size() &&
               candidate.substr(0, kCatbox.size()) == kCatbox) {
        candidate.remove_prefix(kCatbox.size());
    }

    if (!is_valid_container_id(candidate)) {
        throw std::runtime_error(
            "catbox: неподдерживаемый формат linux.cgroupsPath '" + std::string(cgroups_path) +
            "' (ожидается <id> или /catbox/<id>)"
        );
    }

    return std::string(candidate);
}

}

ContainerConfig container_config_from_oci_spec(const OciSpec& spec, const std::filesystem::path& bundle_dir) {
    validate_oci_spec(spec);

    for (const OciNamespace& ns_entry : spec.linux_config.namespaces) {
        if (!ns_entry.path.empty()) {
            throw std::runtime_error(
                "catbox: подключение к существующим пространствам имён через linux.namespaces[].path пока не поддерживается"
            );
        }
    }

    std::filesystem::path root_p(spec.root.path);
    if (root_p.is_relative()) {
        root_p = bundle_dir / root_p;
    }

    ContainerConfig config;
    config.rootfs_path = root_p.lexically_normal().string();
    config.hostname = spec.hostname;
    config.command = spec.process.args;
    config.env = spec.process.env;
    config.working_dir = spec.process.cwd;
    config.uid = spec.process.user.uid;
    config.gid = spec.process.user.gid;
    config.readonly_rootfs = spec.root.readonly;
    config.capabilities = spec.process.capabilities.has_value()
        ? spec.process.capabilities
        : default_oci_capabilities();
    config.no_new_privileges = spec.process.no_new_privileges;
    config.container_id = extract_container_id_from_cgroups_path(spec.linux_config.cgroups_path);

    if (spec.linux_config.resources.has_value()) {
        const OciLinuxResources& res = *spec.linux_config.resources;
        if (res.memory.has_value() && res.memory->limit.has_value()) {
            config.memory_limit_bytes = *res.memory->limit;
        }
        if (res.cpu.has_value() && res.cpu->quota.has_value()) {
            config.cpu_limit = CpuLimit{*res.cpu->quota, res.cpu->period.value_or(100000U)};
        }
        if (res.pids.has_value() && res.pids->limit.has_value()) {
            config.pids_limit = *res.pids->limit;
        }
    }

    return config;
}

ContainerConfig load_oci_bundle(const std::filesystem::path& bundle_dir) {
    if (bundle_dir.empty()) {
        throw std::runtime_error("catbox: путь к каталогу OCI bundle не может быть пустым");
    }

    std::error_code ec;
    if (!std::filesystem::exists(bundle_dir, ec) || ec) {
        throw std::runtime_error(
            "catbox: каталог OCI bundle не найден: '" + bundle_dir.string() + "'"
        );
    }

    if (!std::filesystem::is_directory(bundle_dir, ec) || ec) {
        throw std::runtime_error(
            "catbox: путь '" + bundle_dir.string() + "' не является каталогом OCI bundle"
        );
    }

    const OciSpec spec = load_oci_spec_file(bundle_dir / "config.json");
    return container_config_from_oci_spec(spec, bundle_dir);
}

}
