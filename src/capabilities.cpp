#include "capabilities.hpp"

#include <cstddef>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#if defined(__linux__) && defined(HAVE_LIBCAP)
#include <cerrno>
#include <cstring>
#include <grp.h>
#include <sys/capability.h>
#include <sys/prctl.h>
#include <unistd.h>
#ifndef PR_SET_KEEPCAPS
#define PR_SET_KEEPCAPS 8
#endif
#endif

namespace catbox {

namespace {

constexpr std::string_view kKnownCapabilities[] = {
    "CAP_CHOWN",
    "CAP_DAC_OVERRIDE",
    "CAP_DAC_READ_SEARCH",
    "CAP_FOWNER",
    "CAP_FSETID",
    "CAP_KILL",
    "CAP_SETGID",
    "CAP_SETUID",
    "CAP_SETPCAP",
    "CAP_LINUX_IMMUTABLE",
    "CAP_NET_BIND_SERVICE",
    "CAP_NET_BROADCAST",
    "CAP_NET_ADMIN",
    "CAP_NET_RAW",
    "CAP_IPC_LOCK",
    "CAP_IPC_OWNER",
    "CAP_SYS_MODULE",
    "CAP_SYS_RAWIO",
    "CAP_SYS_CHROOT",
    "CAP_SYS_PTRACE",
    "CAP_SYS_PACCT",
    "CAP_SYS_ADMIN",
    "CAP_SYS_BOOT",
    "CAP_SYS_NICE",
    "CAP_SYS_RESOURCE",
    "CAP_SYS_TIME",
    "CAP_SYS_TTY_CONFIG",
    "CAP_MKNOD",
    "CAP_LEASE",
    "CAP_AUDIT_WRITE",
    "CAP_AUDIT_CONTROL",
    "CAP_SETFCAP",
    "CAP_MAC_OVERRIDE",
    "CAP_MAC_ADMIN",
    "CAP_SYSLOG",
    "CAP_WAKE_ALARM",
    "CAP_BLOCK_SUSPEND",
    "CAP_AUDIT_READ",
    "CAP_PERFMON",
    "CAP_BPF",
    "CAP_CHECKPOINT_RESTORE"
};

constexpr std::size_t kKnownCapabilitiesCount =
    sizeof(kKnownCapabilities) / sizeof(kKnownCapabilities[0]);

char ascii_toupper(char ch) noexcept {
    if (ch >= 'a' && ch <= 'z') {
        return static_cast<char>(ch - ('a' - 'A'));
    }
    return ch;
}

bool is_uppercase_cap_format(std::string_view name) noexcept {
    constexpr std::string_view kPrefix = "CAP_";
    if (name.size() <= kPrefix.size() || name.substr(0, kPrefix.size()) != kPrefix) {
        return false;
    }
    for (char ch : name) {
        if (ch >= 'a' && ch <= 'z') {
            return false;
        }
    }
    return true;
}

bool equals_ignore_case(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (ascii_toupper(a[i]) != ascii_toupper(b[i])) {
            return false;
        }
    }
    return true;
}

std::string normalize_cap_token(std::string_view raw) {
    std::string upper;
    upper.reserve(raw.size() + 4U);
    for (char ch : raw) {
        upper.push_back(ascii_toupper(ch));
    }
    constexpr std::string_view kPrefix = "CAP_";
    if (upper.size() < kPrefix.size() || upper.substr(0, kPrefix.size()) != kPrefix) {
        upper.insert(0, kPrefix);
    }
    return upper;
}

bool contains_string(const std::vector<std::string>& list, std::string_view value) {
    for (const std::string& item : list) {
        if (item == value) {
            return true;
        }
    }
    return false;
}

void push_unique(std::vector<std::string>& list, std::string value) {
    if (!contains_string(list, value)) {
        list.push_back(std::move(value));
    }
}

void remove_string(std::vector<std::string>& list, std::string_view value) {
    std::size_t write_idx = 0;
    for (std::size_t read_idx = 0; read_idx < list.size(); ++read_idx) {
        if (list[read_idx] != value) {
            if (write_idx != read_idx) {
                list[write_idx] = std::move(list[read_idx]);
            }
            ++write_idx;
        }
    }
    list.resize(write_idx);
}

void deduplicate_preserving_order(std::vector<std::string>& list) {
    std::vector<std::string> unique;
    unique.reserve(list.size());
    for (std::string& item : list) {
        if (!contains_string(unique, item)) {
            unique.push_back(std::move(item));
        }
    }
    list = std::move(unique);
}

void validate_list_entries(const std::vector<std::string>& list, std::string_view list_name) {
    for (const std::string& entry : list) {
        if (!is_uppercase_cap_format(entry) || !parse_capability_name(entry).has_value()) {
            throw std::runtime_error(
                "catbox: недопустимое или неизвестное имя capability '" + entry +
                "' в process.capabilities." + std::string(list_name)
            );
        }
    }
}

std::string resolve_canonical_capability(std::string_view token) {
    const std::optional<int> parsed = parse_capability_name(token);
    if (!parsed.has_value()) {
        throw std::runtime_error(
            "catbox: неизвестное имя capability '" + std::string(token) + "'"
        );
    }
    std::string canonical = capability_value_to_name(*parsed);
    if (canonical.empty()) {
        canonical = normalize_cap_token(token);
    }
    return canonical;
}

#if defined(__linux__) && defined(HAVE_LIBCAP)
class ScopedCap {
public:
    ScopedCap() : handle_(::cap_init()) {
        if (handle_ == nullptr) {
            throw std::runtime_error(
                "cap_init(): " + std::string(std::strerror(errno))
            );
        }
    }

    ~ScopedCap() {
        if (handle_ != nullptr) {
            ::cap_free(handle_);
            handle_ = nullptr;
        }
    }

    ScopedCap(const ScopedCap&) = delete;
    ScopedCap& operator=(const ScopedCap&) = delete;

    cap_t get() const noexcept {
        return handle_;
    }

private:
    cap_t handle_ = nullptr;
};

bool contains_int(const std::vector<int>& values, int target) noexcept {
    for (int v : values) {
        if (v == target) {
            return true;
        }
    }
    return false;
}

std::vector<int> resolve_cap_values(const std::vector<std::string>& names) {
    std::vector<int> values;
    values.reserve(names.size());
    for (const std::string& name : names) {
        const std::optional<int> parsed = parse_capability_name(name);
        if (!parsed.has_value()) {
            throw std::runtime_error(
                "catbox: неизвестное имя capability '" + name + "'"
            );
        }
        if (!contains_int(values, *parsed)) {
            values.push_back(*parsed);
        }
    }
    return values;
}

void set_cap_flag_values(cap_t handle, cap_flag_t flag, const std::vector<int>& values) {
    if (values.empty()) {
        return;
    }
    std::vector<cap_value_t> raw_values;
    raw_values.reserve(values.size());
    for (int v : values) {
        raw_values.push_back(static_cast<cap_value_t>(v));
    }
    if (::cap_set_flag(handle, flag, static_cast<int>(raw_values.size()), raw_values.data(), CAP_SET) < 0) {
        throw std::runtime_error(
            "cap_set_flag(): " + std::string(std::strerror(errno))
        );
    }
}
#endif

std::vector<std::string> runtime_grantable_all_capabilities() {
#if defined(__linux__) && defined(HAVE_LIBCAP)
    struct ScopedProcCaps {
        cap_t handle = nullptr;
        ~ScopedProcCaps() {
            if (handle != nullptr) {
                ::cap_free(handle);
            }
        }
    };
    ScopedProcCaps proc_caps{(::geteuid() == 0U) ? ::cap_get_proc() : nullptr};
    std::vector<std::string> result;
    result.reserve(kKnownCapabilitiesCount);
    for (std::size_t idx = 0; idx < kKnownCapabilitiesCount; ++idx) {
        const int cap_val = static_cast<int>(idx);
        const int bset = ::prctl(PR_CAPBSET_READ, static_cast<unsigned long>(cap_val), 0UL, 0UL, 0UL);
        if (bset < 0 && errno == EINVAL) {
            break;
        }
        if (proc_caps.handle != nullptr) {
            cap_flag_value_t flag_val = CAP_CLEAR;
            if (::cap_get_flag(proc_caps.handle, static_cast<cap_value_t>(cap_val), CAP_PERMITTED, &flag_val) < 0 ||
                flag_val != CAP_SET) {
                continue;
            }
        }
        result.emplace_back(kKnownCapabilities[idx]);
    }
    return result;
#else
    return all_known_capabilities();
#endif
}

}

bool has_libcap_support() noexcept {
#if defined(__linux__) && defined(HAVE_LIBCAP)
    return true;
#else
    return false;
#endif
}

std::optional<int> parse_capability_name(std::string_view name) {
    if (name.empty()) {
        return std::nullopt;
    }

    const std::string normalized = normalize_cap_token(name);
    if (normalized.size() <= 4U) {
        return std::nullopt;
    }

    for (std::size_t idx = 0; idx < kKnownCapabilitiesCount; ++idx) {
        if (kKnownCapabilities[idx] == normalized) {
            return static_cast<int>(idx);
        }
    }

#if defined(__linux__) && defined(HAVE_LIBCAP)
    cap_value_t parsed = 0;
    if (::cap_from_name(normalized.c_str(), &parsed) == 0 && parsed >= 0) {
        return static_cast<int>(parsed);
    }
#endif

    return std::nullopt;
}

std::string capability_value_to_name(int cap_value) {
    if (cap_value < 0) {
        return "";
    }
    const std::size_t idx = static_cast<std::size_t>(cap_value);
    if (idx < kKnownCapabilitiesCount) {
        return std::string(kKnownCapabilities[idx]);
    }

#if defined(__linux__) && defined(HAVE_LIBCAP)
    char* raw_name = ::cap_to_name(static_cast<cap_value_t>(cap_value));
    if (raw_name == nullptr) {
        return "";
    }
    std::string result;
    for (const char* p = raw_name; *p != '\0'; ++p) {
        result.push_back(ascii_toupper(*p));
    }
    ::cap_free(raw_name);
    return result;
#else
    return "";
#endif
}

std::vector<std::string> all_known_capabilities() {
    std::vector<std::string> result;
    result.reserve(kKnownCapabilitiesCount);
    for (std::size_t idx = 0; idx < kKnownCapabilitiesCount; ++idx) {
        result.emplace_back(kKnownCapabilities[idx]);
    }
    return result;
}

std::vector<std::string> default_container_capabilities() {
    return {
        "CAP_AUDIT_WRITE",
        "CAP_CHOWN",
        "CAP_DAC_OVERRIDE",
        "CAP_FOWNER",
        "CAP_FSETID",
        "CAP_KILL",
        "CAP_NET_BIND_SERVICE",
        "CAP_SETFCAP",
        "CAP_SETGID",
        "CAP_SETPCAP",
        "CAP_SETUID"
    };
}

OciCapabilities default_oci_capabilities() {
    OciCapabilities caps;
    const std::vector<std::string> defaults = default_container_capabilities();
    caps.bounding = defaults;
    caps.effective = defaults;
    caps.permitted = defaults;
    return caps;
}

void validate_capability_sets(const OciCapabilities& caps) {
    validate_list_entries(caps.bounding, "bounding");
    validate_list_entries(caps.effective, "effective");
    validate_list_entries(caps.inheritable, "inheritable");
    validate_list_entries(caps.permitted, "permitted");
    validate_list_entries(caps.ambient, "ambient");

    for (const std::string& cap : caps.effective) {
        if (!contains_string(caps.permitted, cap)) {
            throw std::runtime_error(
                "catbox: capability '" + cap + "' в effective должна присутствовать в permitted"
            );
        }
    }

    for (const std::string& cap : caps.ambient) {
        if (!contains_string(caps.permitted, cap)) {
            throw std::runtime_error(
                "catbox: capability '" + cap + "' в ambient должна присутствовать в permitted"
            );
        }
        if (!contains_string(caps.inheritable, cap)) {
            throw std::runtime_error(
                "catbox: capability '" + cap + "' в ambient должна присутствовать в inheritable"
            );
        }
        if (!contains_string(caps.bounding, cap)) {
            throw std::runtime_error(
                "catbox: capability '" + cap + "' в ambient должна присутствовать в bounding"
            );
        }
    }
}

OciCapabilities resolve_capability_sets(
    const std::optional<OciCapabilities>& base_caps,
    const std::vector<std::string>& cap_drop,
    const std::vector<std::string>& cap_add
) {
    OciCapabilities result = base_caps.has_value() ? *base_caps : default_oci_capabilities();
    deduplicate_preserving_order(result.bounding);
    deduplicate_preserving_order(result.effective);
    deduplicate_preserving_order(result.inheritable);
    deduplicate_preserving_order(result.permitted);
    deduplicate_preserving_order(result.ambient);

    for (const std::string& token : cap_drop) {
        if (equals_ignore_case(token, "ALL")) {
            result.bounding.clear();
            result.effective.clear();
            result.inheritable.clear();
            result.permitted.clear();
            result.ambient.clear();
            continue;
        }
        const std::string canonical = resolve_canonical_capability(token);
        remove_string(result.bounding, canonical);
        remove_string(result.effective, canonical);
        remove_string(result.inheritable, canonical);
        remove_string(result.permitted, canonical);
        remove_string(result.ambient, canonical);
    }

    for (const std::string& token : cap_add) {
        if (equals_ignore_case(token, "ALL")) {
            for (const std::string& cap : runtime_grantable_all_capabilities()) {
                push_unique(result.bounding, cap);
                push_unique(result.effective, cap);
                push_unique(result.permitted, cap);
            }
            continue;
        }
        const std::string canonical = resolve_canonical_capability(token);
        push_unique(result.bounding, canonical);
        push_unique(result.effective, canonical);
        push_unique(result.permitted, canonical);
    }

    validate_capability_sets(result);
    return result;
}

void apply_capabilities(const OciCapabilities& caps, bool verbose) {
    apply_capabilities_and_user(caps, 0U, 0U, verbose);
}

void apply_capabilities_and_user(
    const OciCapabilities& caps,
    std::uint32_t uid,
    std::uint32_t gid,
    bool verbose
) {
    validate_capability_sets(caps);

#if defined(__linux__) && defined(HAVE_LIBCAP)
    if (::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0UL, 0UL, 0UL) < 0 && errno != EINVAL) {
        throw std::runtime_error(
            "prctl(PR_CAP_AMBIENT_CLEAR_ALL): " + std::string(std::strerror(errno))
        );
    }

    const std::vector<int> bounding_vals = resolve_cap_values(caps.bounding);
    const std::vector<int> permitted_vals = resolve_cap_values(caps.permitted);
    const std::vector<int> effective_vals = resolve_cap_values(caps.effective);
    const std::vector<int> inheritable_vals = resolve_cap_values(caps.inheritable);
    const std::vector<int> ambient_vals = resolve_cap_values(caps.ambient);

    std::size_t dropped_count = 0;
    for (int cap_val = 0; cap_val <= 63; ++cap_val) {
        const int present = ::prctl(
            PR_CAPBSET_READ,
            static_cast<unsigned long>(cap_val),
            0UL,
            0UL,
            0UL
        );
        if (present < 0) {
            if (errno == EINVAL) {
                break;
            }
            throw std::runtime_error(
                "prctl(PR_CAPBSET_READ): " + std::string(std::strerror(errno))
            );
        }
        if (present > 0 && !contains_int(bounding_vals, cap_val)) {
            if (::prctl(PR_CAPBSET_DROP, static_cast<unsigned long>(cap_val), 0UL, 0UL, 0UL) < 0) {
                throw std::runtime_error(
                    "prctl(PR_CAPBSET_DROP, " + std::to_string(cap_val) + "): " +
                    std::string(std::strerror(errno))
                );
            }
            ++dropped_count;
        }
    }

    if (::setgroups(0U, nullptr) < 0) {
        throw std::runtime_error(
            "setgroups(0, nullptr): " + std::string(std::strerror(errno))
        );
    }

    if (uid != 0U || gid != 0U) {
        const gid_t target_gid = static_cast<gid_t>(gid);
        if (::setresgid(target_gid, target_gid, target_gid) < 0) {
            throw std::runtime_error(
                "setresgid(" + std::to_string(gid) + "): " + std::string(std::strerror(errno))
            );
        }
        if (uid != 0U) {
            if (::prctl(PR_SET_KEEPCAPS, 1UL, 0UL, 0UL, 0UL) < 0) {
                throw std::runtime_error(
                    "prctl(PR_SET_KEEPCAPS, 1): " + std::string(std::strerror(errno))
                );
            }
            const uid_t target_uid = static_cast<uid_t>(uid);
            if (::setresuid(target_uid, target_uid, target_uid) < 0) {
                const int saved_errno = errno;
                ::prctl(PR_SET_KEEPCAPS, 0UL, 0UL, 0UL, 0UL);
                throw std::runtime_error(
                    "setresuid(" + std::to_string(uid) + "): " + std::string(std::strerror(saved_errno))
                );
            }
            if (::prctl(PR_SET_KEEPCAPS, 0UL, 0UL, 0UL, 0UL) < 0) {
                throw std::runtime_error(
                    "prctl(PR_SET_KEEPCAPS, 0): " + std::string(std::strerror(errno))
                );
            }
        }
    }

    ScopedCap cap_state;
    if (::cap_clear(cap_state.get()) < 0) {
        throw std::runtime_error(
            "cap_clear(): " + std::string(std::strerror(errno))
        );
    }

    set_cap_flag_values(cap_state.get(), CAP_PERMITTED, permitted_vals);
    set_cap_flag_values(cap_state.get(), CAP_EFFECTIVE, effective_vals);
    set_cap_flag_values(cap_state.get(), CAP_INHERITABLE, inheritable_vals);

    if (::cap_set_proc(cap_state.get()) < 0) {
        throw std::runtime_error(
            "cap_set_proc(): " + std::string(std::strerror(errno))
        );
    }

    for (int cap_val : ambient_vals) {
        if (::prctl(
                PR_CAP_AMBIENT,
                PR_CAP_AMBIENT_RAISE,
                static_cast<unsigned long>(cap_val),
                0UL,
                0UL
            ) < 0) {
            throw std::runtime_error(
                "prctl(PR_CAP_AMBIENT_RAISE, " + std::to_string(cap_val) + "): " +
                std::string(std::strerror(errno))
            );
        }
    }

    if (verbose) {
        std::cerr << "catbox [info]: применены POSIX capabilities (сброшено из bounding: "
                  << dropped_count << ", effective=" << caps.effective.size()
                  << ", permitted=" << caps.permitted.size()
                  << ", inheritable=" << caps.inheritable.size()
                  << ", ambient=" << caps.ambient.size() << ")\n";
        if (uid != 0U || gid != 0U) {
            std::cerr << "catbox [info]: установлен непривилегированный пользователь контейнера uid="
                      << uid << " gid=" << gid << "\n";
        }
    }
#else
    (void)uid;
    (void)gid;
    (void)verbose;
    throw std::runtime_error(
        "catbox: сброс POSIX capabilities недоступен: рантайм собран без библиотеки libcap"
    );
#endif
}

}
