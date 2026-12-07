#include "cli.hpp"
#include "capabilities.hpp"
#include "cgroup.hpp"
#include "oci.hpp"
#include "seccomp.hpp"
#include <climits>
#include <cstddef>
#include <exception>
#include <filesystem>
#include <iostream>
#include <limits>
#include <sys/resource.h>
#include <unistd.h>
#include <utility>

#ifndef HOST_NAME_MAX
#define HOST_NAME_MAX 64
#endif

namespace catbox {

namespace {

enum class OptionMatch {
    NoMatch,
    Matched,
    MissingValue
};

bool starts_with(std::string_view text, std::string_view prefix) {
    return text.size() >= prefix.size() && text.substr(0, prefix.size()) == prefix;
}

OptionMatch parse_short_or_long_option(
    const std::vector<std::string_view>& args,
    std::size_t& index,
    std::string_view flag,
    std::string_view prefix,
    std::string_view short_flag,
    std::string_view& value_out
) {
    const std::string_view arg = args[index];
    if (arg == flag || (!short_flag.empty() && arg == short_flag)) {
        if (index + 1 >= args.size()) {
            std::cerr << "catbox: флаг " << arg << " требует аргумент\n";
            return OptionMatch::MissingValue;
        }
        value_out = args[index + 1];
        index += 2;
        return OptionMatch::Matched;
    }
    if (starts_with(arg, prefix)) {
        value_out = arg.substr(prefix.size());
        index += 1;
        return OptionMatch::Matched;
    }
    return OptionMatch::NoMatch;
}

OptionMatch parse_value_option(
    const std::vector<std::string_view>& args,
    std::size_t& index,
    std::string_view flag,
    std::string_view prefix,
    std::string_view& value_out
) {
    return parse_short_or_long_option(args, index, flag, prefix, std::string_view{}, value_out);
}

bool is_hostname_char(char ch) {
    return (ch >= 'a' && ch <= 'z') ||
           (ch >= 'A' && ch <= 'Z') ||
           (ch >= '0' && ch <= '9') ||
           ch == '-' ||
           ch == '.';
}

char ascii_tolower(char ch) {
    if (ch >= 'A' && ch <= 'Z') {
        return static_cast<char>(ch + ('a' - 'A'));
    }
    return ch;
}

bool equals_ignore_case(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t idx = 0; idx < a.size(); ++idx) {
        if (ascii_tolower(a[idx]) != ascii_tolower(b[idx])) {
            return false;
        }
    }
    return true;
}

bool parse_cap_list_option(
    const std::vector<std::string_view>& args,
    std::size_t& index,
    std::string_view flag,
    std::string_view prefix,
    std::vector<std::string>& out,
    bool& matched_out
) {
    matched_out = false;
    std::string_view value;
    const OptionMatch match = parse_value_option(args, index, flag, prefix, value);
    if (match == OptionMatch::MissingValue) {
        return false;
    }
    if (match == OptionMatch::NoMatch) {
        return true;
    }
    matched_out = true;
    if (value.empty() || (!equals_ignore_case(value, "ALL") && !parse_capability_name(value).has_value())) {
        std::cerr << "catbox: недопустимое имя capability '" << value
                  << "' для флага " << flag << " (ожидается CAP_... или ALL)\n";
        return false;
    }
    out.emplace_back(value);
    return true;
}

std::optional<std::uint32_t> parse_u32_decimal(std::string_view part) noexcept {
    if (part.empty()) {
        return std::nullopt;
    }
    constexpr std::uint64_t kMaxU32 = std::numeric_limits<std::uint32_t>::max();
    std::uint64_t value = 0;
    for (const char ch : part) {
        if (ch < '0' || ch > '9') {
            return std::nullopt;
        }
        value = value * 10U + static_cast<std::uint64_t>(ch - '0');
        if (value > kMaxU32) {
            return std::nullopt;
        }
    }
    return static_cast<std::uint32_t>(value);
}

std::optional<std::uint64_t> parse_rlimit_value(std::string_view text) noexcept {
    if (text.empty()) {
        return std::nullopt;
    }
    if (equals_ignore_case(text, "unlimited") ||
        equals_ignore_case(text, "infinity") ||
        text == "-1") {
        return static_cast<std::uint64_t>(RLIM_INFINITY);
    }
    constexpr std::uint64_t kMaxU64 = std::numeric_limits<std::uint64_t>::max();
    std::uint64_t value = 0;
    for (const char ch : text) {
        if (ch < '0' || ch > '9') {
            return std::nullopt;
        }
        const std::uint64_t digit = static_cast<std::uint64_t>(ch - '0');
        if (value > (kMaxU64 - digit) / 10U) {
            return std::nullopt;
        }
        value = value * 10U + digit;
    }
    return value;
}

void upsert_rlimit(std::vector<OciRlimit>& target, const OciRlimit& item) {
    for (OciRlimit& existing : target) {
        if (existing.type == item.type) {
            existing.soft = item.soft;
            existing.hard = item.hard;
            return;
        }
    }
    target.push_back(item);
}

void append_unique_paths(std::vector<std::string>& target, const std::vector<std::string>& extra) {
    for (const std::string& path : extra) {
        bool found = false;
        for (const std::string& existing : target) {
            if (existing == path) {
                found = true;
                break;
            }
        }
        if (!found) {
            target.push_back(path);
        }
    }
}

}

void print_help() {
    std::cout << "catbox — контейнерный рантайм для Linux (C++17, namespaces, pivot_root, cgroups v2)\n\n"
              << "Использование:\n"
              << "  catbox run [OPTIONS] --rootfs <PATH> [--] <COMMAND> [ARGS...]   Запуск процесса в изолированном контейнере\n"
              << "  catbox run [OPTIONS] --bundle <PATH> [--] [COMMAND [ARGS...]]   Запуск контейнера из каталога OCI bundle\n"
              << "  catbox run --help, -h                                            Справка по подкоманде run\n"
              << "  catbox spec [OPTIONS]                                            Сгенерировать стандартный шаблон OCI config.json\n"
              << "  catbox spec --help, -h                                           Справка по подкоманде spec\n"
              << "  catbox --help, -h                                                Показать общую справку\n"
              << "  catbox --version, -v                                             Показать версию\n";
}

void print_run_help() {
    std::cout << "Использование:\n"
              << "  catbox run [OPTIONS] --rootfs <PATH> [--] <COMMAND> [ARGS...]\n"
              << "  catbox run [OPTIONS] --bundle <PATH> [--] [COMMAND [ARGS...]]\n\n"
              << "Источник конфигурации (указывается один из параметров):\n"
              << "  --rootfs <PATH>, --rootfs=<PATH>              Путь к каталогу корневой файловой системы (rootfs)\n"
              << "  --bundle <PATH>, --bundle=<PATH>, -b <PATH>   Каталог OCI bundle с файлом config.json (команда в CLI опциональна)\n\n"
              << "Опции:\n"
              << "  --id <ID>, --id=<ID>                          Идентификатор контейнера и группы cgroups v2 (по умолчанию: cg-<PID>)\n"
              << "  --hostname <NAME>, --hostname=<NAME>          Имя хоста в UTS-пространстве имён (по умолчанию: catbox)\n"
              << "  --user <UID[:GID]>, -u <UID[:GID]>            Числовые UID и GID процесса контейнера (по умолчанию: 0:0)\n"
              << "  --net <none|host>, --net=<none|host>          Режим сетевого пространства имён (none: CLONE_NEWNET + lo, host: сеть хоста)\n"
              << "  --memory <LIMIT>, --memory=<LIMIT>            Лимит оперативной памяти memory.max (например: 64M, 512MiB, 1G)\n"
              << "  --cpu <CORES>, --cpu=<CORES>                  Лимит процессорного времени cpu.max в ядрах (например: 0.5, 1, 2.5)\n"
              << "  --pids <COUNT>, --pids=<COUNT>                Максимальное число процессов/потоков pids.max (1..4194304)\n"
              << "  --shm-size <LIMIT>, --shm-size=<LIMIT>        Размер tmpfs /dev/shm (например: 16M, 64M; по умолчанию: 64M)\n"
              << "  --rlimit <TYPE=SOFT[:HARD]>                   Ограничение ресурса процесса setrlimit (например: nofile=1024:4096, core=0)\n"
              << "  --cap-drop <CAP|ALL>, --cap-drop=<CAP|ALL>    Удалить capability из контейнера (флаг можно повторять)\n"
              << "  --cap-add <CAP|ALL>, --cap-add=<CAP|ALL>      Добавить capability в контейнер (флаг можно повторять)\n"
              << "  --seccomp <FILE>, --seccomp=<FILE>            Загрузить JSON-профиль фильтрации системных вызовов seccomp\n"
              << "  --no-seccomp                                  Отключить фильтр системных вызовов seccomp\n"
              << "  --mask-path <PATH>, --mask-path=<PATH>        Замаскировать путь внутри контейнера (/dev/null или пустая ro tmpfs)\n"
              << "  --readonly-path <PATH>                        Перемонтировать путь внутри контейнера в режим только для чтения\n"
              << "  --no-new-privileges                           Запретить повышение привилегий (по умолчанию для --rootfs)\n"
              << "  --allow-new-privileges                        Разрешить повышение привилегий (отключает PR_SET_NO_NEW_PRIVS)\n"
              << "  --stats                                       Вывести сводную статистику ресурсов в stderr после завершения\n"
              << "  --stats-json                                  Вывести статистику ресурсов в формате JSON в stderr после завершения\n"
              << "  --verbose                                     Выводить диагностические сообщения рантайма в stderr\n"
              << "  --new-session                                 Создать новую сессию терминала (setsid) перед execvp\n"
              << "  --help, -h                                    Показать эту справку и выйти\n"
              << "  --                                            Конец опций рантайма (далее передаётся команда контейнера)\n";
}

void print_spec_help() {
    std::cout << "Использование:\n"
              << "  catbox spec [OPTIONS]\n\n"
              << "Опции:\n"
              << "  --bundle <PATH>, --bundle=<PATH>, -b <PATH>   Каталог OCI bundle (сохраняет <PATH>/config.json)\n"
              << "  --output <FILE>, --output=<FILE>, -o <FILE>   Путь к выходному файлу (по умолчанию: config.json, несовместим с --bundle)\n"
              << "  --rootfs <PATH>, --rootfs=<PATH>              Путь root.path в шаблоне (по умолчанию: rootfs)\n"
              << "  --hostname <NAME>, --hostname=<NAME>          Имя хоста в шаблоне (по умолчанию: catbox)\n"
              << "  --force, -f                                   Перезаписать существующий файл\n"
              << "  --help, -h                                    Показать эту справку и выйти\n";
}

void print_version() {
    std::cout << "catbox 0.2.0 (Linux C++17 container runtime)\n";
}

bool has_root_privileges() {
    return ::geteuid() == 0;
}

bool is_valid_hostname(std::string_view hostname) {
    if (hostname.empty() || hostname.size() > static_cast<std::size_t>(HOST_NAME_MAX)) {
        return false;
    }

    if (hostname.front() == '-' || hostname.front() == '.' ||
        hostname.back() == '-' || hostname.back() == '.') {
        return false;
    }

    char prev = '\0';
    for (char ch : hostname) {
        if (!is_hostname_char(ch)) {
            return false;
        }
        if ((ch == '.' && prev == '.') ||
            (ch == '-' && prev == '.') ||
            (ch == '.' && prev == '-')) {
            return false;
        }
        prev = ch;
    }

    return true;
}

std::optional<UserSpec> parse_user_spec(std::string_view text) {
    if (text.empty()) {
        return std::nullopt;
    }
    const std::size_t colon_pos = text.find(':');
    if (colon_pos == std::string_view::npos) {
        const std::optional<std::uint32_t> uid = parse_u32_decimal(text);
        if (!uid.has_value()) {
            return std::nullopt;
        }
        return UserSpec{*uid, *uid};
    }

    const std::optional<std::uint32_t> uid = parse_u32_decimal(text.substr(0, colon_pos));
    const std::optional<std::uint32_t> gid = parse_u32_decimal(text.substr(colon_pos + 1U));
    if (!uid.has_value() || !gid.has_value()) {
        return std::nullopt;
    }
    return UserSpec{*uid, *gid};
}

std::optional<std::uint64_t> parse_memory_limit(std::string_view text) {
    if (text.empty()) {
        return std::nullopt;
    }

    std::size_t pos = 0;
    std::uint64_t value = 0;
    constexpr std::uint64_t kMaxU64 = std::numeric_limits<std::uint64_t>::max();

    while (pos < text.size() && text[pos] >= '0' && text[pos] <= '9') {
        const std::uint64_t digit = static_cast<std::uint64_t>(text[pos] - '0');
        if (value > (kMaxU64 - digit) / 10U) {
            return std::nullopt;
        }
        value = value * 10U + digit;
        ++pos;
    }

    if (pos == 0) {
        return std::nullopt;
    }

    const std::string_view suffix = text.substr(pos);
    std::uint64_t multiplier = 1U;

    if (suffix.empty() || equals_ignore_case(suffix, "b")) {
        multiplier = 1U;
    } else if (equals_ignore_case(suffix, "k") ||
               equals_ignore_case(suffix, "kb") ||
               equals_ignore_case(suffix, "kib")) {
        multiplier = 1024U;
    } else if (equals_ignore_case(suffix, "m") ||
               equals_ignore_case(suffix, "mb") ||
               equals_ignore_case(suffix, "mib")) {
        multiplier = 1024U * 1024U;
    } else if (equals_ignore_case(suffix, "g") ||
               equals_ignore_case(suffix, "gb") ||
               equals_ignore_case(suffix, "gib")) {
        multiplier = 1024U * 1024U * 1024U;
    } else {
        return std::nullopt;
    }

    if (value == 0 || value > kMaxU64 / multiplier) {
        return std::nullopt;
    }

    const std::uint64_t total_bytes = value * multiplier;
    if (total_bytes < 4096U) {
        return std::nullopt;
    }

    return total_bytes;
}

std::optional<CpuLimit> parse_cpu_limit(std::string_view text) {
    if (text.empty()) {
        return std::nullopt;
    }

    constexpr std::uint64_t kDefaultPeriodUs = 100000U;
    constexpr std::uint64_t kMaxCores = 1000000U;

    std::size_t pos = 0;
    std::uint64_t whole = 0;

    while (pos < text.size() && text[pos] >= '0' && text[pos] <= '9') {
        const std::uint64_t digit = static_cast<std::uint64_t>(text[pos] - '0');
        if (whole > (kMaxCores - digit) / 10U) {
            return std::nullopt;
        }
        whole = whole * 10U + digit;
        ++pos;
    }

    if (pos == 0) {
        return std::nullopt;
    }

    std::uint64_t frac_us = 0;
    if (pos < text.size()) {
        if (text[pos] != '.') {
            return std::nullopt;
        }
        ++pos;
        if (pos >= text.size()) {
            return std::nullopt;
        }

        std::uint64_t scale = kDefaultPeriodUs;
        while (pos < text.size()) {
            if (text[pos] < '0' || text[pos] > '9') {
                return std::nullopt;
            }
            const std::uint64_t digit = static_cast<std::uint64_t>(text[pos] - '0');
            if (scale >= 10U) {
                scale /= 10U;
                frac_us += digit * scale;
            } else if (digit != 0) {
                return std::nullopt;
            }
            ++pos;
        }
    }

    if (whole == kMaxCores && frac_us > 0) {
        return std::nullopt;
    }

    const std::uint64_t quota_us = whole * kDefaultPeriodUs + frac_us;
    if (quota_us < 1000U) {
        return std::nullopt;
    }

    return CpuLimit{quota_us, kDefaultPeriodUs};
}

std::optional<std::uint64_t> parse_pids_limit(std::string_view text) {
    if (text.empty()) {
        return std::nullopt;
    }

    constexpr std::uint64_t kMaxPids = 4194304U;
    std::uint64_t value = 0;

    for (char ch : text) {
        if (ch < '0' || ch > '9') {
            return std::nullopt;
        }
        const std::uint64_t digit = static_cast<std::uint64_t>(ch - '0');
        if (value > (kMaxPids - digit) / 10U) {
            return std::nullopt;
        }
        value = value * 10U + digit;
    }

    if (value == 0 || value > kMaxPids) {
        return std::nullopt;
    }

    return value;
}

std::optional<NetworkMode> parse_network_mode(std::string_view text) noexcept {
    if (equals_ignore_case(text, "none")) {
        return NetworkMode::None;
    }
    if (equals_ignore_case(text, "host")) {
        return NetworkMode::Host;
    }
    return std::nullopt;
}

std::optional<OciRlimit> parse_rlimit_spec(std::string_view text) {
    const std::size_t eq_pos = text.find('=');
    if (eq_pos == std::string_view::npos || eq_pos == 0U || eq_pos + 1U >= text.size()) {
        return std::nullopt;
    }
    const std::optional<std::string> canonical_type = normalize_rlimit_type(text.substr(0U, eq_pos));
    if (!canonical_type.has_value()) {
        return std::nullopt;
    }

    const std::string_view value_part = text.substr(eq_pos + 1U);
    const std::size_t colon_pos = value_part.find(':');
    if (colon_pos == std::string_view::npos) {
        const std::optional<std::uint64_t> limit = parse_rlimit_value(value_part);
        if (!limit.has_value()) {
            return std::nullopt;
        }
        return OciRlimit{*canonical_type, *limit, *limit};
    }

    if (value_part.find(':', colon_pos + 1U) != std::string_view::npos) {
        return std::nullopt;
    }
    const std::optional<std::uint64_t> soft = parse_rlimit_value(value_part.substr(0U, colon_pos));
    const std::optional<std::uint64_t> hard = parse_rlimit_value(value_part.substr(colon_pos + 1U));
    if (!soft.has_value() || !hard.has_value() || *soft > *hard) {
        return std::nullopt;
    }
    return OciRlimit{*canonical_type, *hard, *soft};
}

ParseResult parse_run_args(const std::vector<std::string_view>& args) {
    ContainerConfig config;
    bool has_bundle = false;
    std::string_view bundle_path;
    bool has_rootfs = false;
    bool has_hostname = false;
    bool has_id = false;
    bool has_no_new_privs = false;
    bool has_allow_new_privs = false;
    bool has_no_seccomp = false;
    bool has_seccomp_file = false;
    std::string_view seccomp_file_path;
    bool has_stats = false;
    bool has_stats_json = false;
    std::optional<UserSpec> cli_user;
    std::optional<NetworkMode> cli_net;
    std::optional<std::uint64_t> cli_memory;
    std::optional<CpuLimit> cli_cpu;
    std::optional<std::uint64_t> cli_pids;
    std::optional<std::uint64_t> cli_shm_size;
    std::vector<OciRlimit> cli_rlimits;
    std::vector<std::string> cli_mask_paths;
    std::vector<std::string> cli_readonly_paths;
    std::vector<std::string> cap_drop_list;
    std::vector<std::string> cap_add_list;
    std::vector<std::string> cli_command;
    std::size_t i = 2;

    while (i < args.size()) {
        const std::string_view arg = args[i];

        if (arg == "--help" || arg == "-h") {
            return {ParseStatus::HelpRequested, std::nullopt};
        }

        if (arg == "--") {
            ++i;
            break;
        }

        std::string_view value;
        OptionMatch match = parse_short_or_long_option(args, i, "--bundle", "--bundle=", "-b", value);
        if (match == OptionMatch::MissingValue) {
            return {ParseStatus::Error, std::nullopt};
        }
        if (match == OptionMatch::Matched) {
            if (value.empty()) {
                std::cerr << "catbox: путь --bundle не может быть пустым\n";
                return {ParseStatus::Error, std::nullopt};
            }
            has_bundle = true;
            bundle_path = value;
            continue;
        }

        match = parse_value_option(args, i, "--rootfs", "--rootfs=", value);
        if (match == OptionMatch::MissingValue) {
            return {ParseStatus::Error, std::nullopt};
        }
        if (match == OptionMatch::Matched) {
            if (value.empty()) {
                std::cerr << "catbox: путь --rootfs не может быть пустым\n";
                return {ParseStatus::Error, std::nullopt};
            }
            config.rootfs_path = std::string(value);
            has_rootfs = true;
            continue;
        }

        match = parse_value_option(args, i, "--hostname", "--hostname=", value);
        if (match == OptionMatch::MissingValue) {
            return {ParseStatus::Error, std::nullopt};
        }
        if (match == OptionMatch::Matched) {
            if (!is_valid_hostname(value)) {
                std::cerr << "catbox: недопустимое имя хоста '" << value
                          << "' (ожидается 1.." << HOST_NAME_MAX
                          << " символов [a-zA-Z0-9.-], без крайних '-' и '.' и без '..')\n";
                return {ParseStatus::Error, std::nullopt};
            }
            config.hostname = std::string(value);
            has_hostname = true;
            continue;
        }

        match = parse_value_option(args, i, "--id", "--id=", value);
        if (match == OptionMatch::MissingValue) {
            return {ParseStatus::Error, std::nullopt};
        }
        if (match == OptionMatch::Matched) {
            if (!is_valid_container_id(value)) {
                std::cerr << "catbox: недопустимый идентификатор контрольной группы '" << value
                          << "' (ожидается 1..64 символа [a-zA-Z0-9._-], первый символ не '.' и не '-', без '..')\n";
                return {ParseStatus::Error, std::nullopt};
            }
            config.container_id = std::string(value);
            has_id = true;
            continue;
        }

        match = parse_short_or_long_option(args, i, "--user", "--user=", "-u", value);
        if (match == OptionMatch::MissingValue) {
            return {ParseStatus::Error, std::nullopt};
        }
        if (match == OptionMatch::Matched) {
            const std::optional<UserSpec> parsed_user = parse_user_spec(value);
            if (!parsed_user.has_value()) {
                std::cerr << "catbox: недопустимый формат пользователя '" << value
                          << "' (ожидается UID или UID:GID)\n";
                return {ParseStatus::Error, std::nullopt};
            }
            cli_user = parsed_user;
            continue;
        }

        match = parse_value_option(args, i, "--net", "--net=", value);
        if (match == OptionMatch::MissingValue) {
            return {ParseStatus::Error, std::nullopt};
        }
        if (match == OptionMatch::Matched) {
            const std::optional<NetworkMode> parsed_net = parse_network_mode(value);
            if (!parsed_net.has_value()) {
                std::cerr << "catbox: недопустимый режим сети '" << value
                          << "' (ожидается none или host)\n";
                return {ParseStatus::Error, std::nullopt};
            }
            cli_net = parsed_net;
            continue;
        }

        match = parse_value_option(args, i, "--shm-size", "--shm-size=", value);
        if (match == OptionMatch::MissingValue) {
            return {ParseStatus::Error, std::nullopt};
        }
        if (match == OptionMatch::Matched) {
            const std::optional<std::uint64_t> parsed_shm = parse_memory_limit(value);
            if (!parsed_shm.has_value()) {
                std::cerr << "catbox: недопустимый размер /dev/shm '" << value
                          << "' (ожидается размер >= 4096 байт, например: 16M, 64M)\n";
                return {ParseStatus::Error, std::nullopt};
            }
            cli_shm_size = parsed_shm;
            continue;
        }

        match = parse_value_option(args, i, "--rlimit", "--rlimit=", value);
        if (match == OptionMatch::MissingValue) {
            return {ParseStatus::Error, std::nullopt};
        }
        if (match == OptionMatch::Matched) {
            const std::optional<OciRlimit> parsed_rl = parse_rlimit_spec(value);
            if (!parsed_rl.has_value()) {
                std::cerr << "catbox: недопустимое ограничение --rlimit '" << value
                          << "' (ожидается TYPE=SOFT[:HARD], где soft <= hard, например: nofile=1024:4096)\n";
                return {ParseStatus::Error, std::nullopt};
            }
            upsert_rlimit(cli_rlimits, *parsed_rl);
            continue;
        }

        match = parse_value_option(args, i, "--seccomp", "--seccomp=", value);
        if (match == OptionMatch::MissingValue) {
            return {ParseStatus::Error, std::nullopt};
        }
        if (match == OptionMatch::Matched) {
            if (value.empty()) {
                std::cerr << "catbox: путь --seccomp не может быть пустым\n";
                return {ParseStatus::Error, std::nullopt};
            }
            has_seccomp_file = true;
            seccomp_file_path = value;
            continue;
        }

        match = parse_value_option(args, i, "--mask-path", "--mask-path=", value);
        if (match == OptionMatch::MissingValue) {
            return {ParseStatus::Error, std::nullopt};
        }
        if (match == OptionMatch::Matched) {
            const std::optional<std::string> normalized = normalize_container_abs_path(value);
            if (!normalized.has_value() || *normalized == "/") {
                std::cerr << "catbox: недопустимый путь --mask-path '" << value
                          << "' (ожидается абсолютный не-корневой путь без '..')\n";
                return {ParseStatus::Error, std::nullopt};
            }
            cli_mask_paths.push_back(*normalized);
            continue;
        }

        match = parse_value_option(args, i, "--readonly-path", "--readonly-path=", value);
        if (match == OptionMatch::MissingValue) {
            return {ParseStatus::Error, std::nullopt};
        }
        if (match == OptionMatch::Matched) {
            const std::optional<std::string> normalized = normalize_container_abs_path(value);
            if (!normalized.has_value()) {
                std::cerr << "catbox: недопустимый путь --readonly-path '" << value
                          << "' (ожидается абсолютный путь без '..')\n";
                return {ParseStatus::Error, std::nullopt};
            }
            cli_readonly_paths.push_back(*normalized);
            continue;
        }

        match = parse_value_option(args, i, "--memory", "--memory=", value);
        if (match == OptionMatch::MissingValue) {
            return {ParseStatus::Error, std::nullopt};
        }
        if (match == OptionMatch::Matched) {
            const std::optional<std::uint64_t> parsed_memory = parse_memory_limit(value);
            if (!parsed_memory.has_value()) {
                std::cerr << "catbox: недопустимый лимит памяти '" << value
                          << "' (ожидается размер >= 4096 байт, например: 64M, 512MiB, 1G)\n";
                return {ParseStatus::Error, std::nullopt};
            }
            cli_memory = parsed_memory;
            continue;
        }

        match = parse_value_option(args, i, "--cpu", "--cpu=", value);
        if (match == OptionMatch::MissingValue) {
            return {ParseStatus::Error, std::nullopt};
        }
        if (match == OptionMatch::Matched) {
            const std::optional<CpuLimit> parsed_cpu = parse_cpu_limit(value);
            if (!parsed_cpu.has_value()) {
                std::cerr << "catbox: недопустимый лимит CPU '" << value
                          << "' (ожидается число ядер >= 0.01 с точностью до 0.00001, например: 0.5, 1, 2.5)\n";
                return {ParseStatus::Error, std::nullopt};
            }
            cli_cpu = parsed_cpu;
            continue;
        }

        match = parse_value_option(args, i, "--pids", "--pids=", value);
        if (match == OptionMatch::MissingValue) {
            return {ParseStatus::Error, std::nullopt};
        }
        if (match == OptionMatch::Matched) {
            const std::optional<std::uint64_t> parsed_pids = parse_pids_limit(value);
            if (!parsed_pids.has_value()) {
                std::cerr << "catbox: недопустимый лимит процессов '" << value
                          << "' (ожидается целое число в диапазоне 1..4194304)\n";
                return {ParseStatus::Error, std::nullopt};
            }
            cli_pids = parsed_pids;
            continue;
        }

        bool cap_matched = false;
        if (!parse_cap_list_option(args, i, "--cap-drop", "--cap-drop=", cap_drop_list, cap_matched)) {
            return {ParseStatus::Error, std::nullopt};
        }
        if (cap_matched) {
            continue;
        }

        if (!parse_cap_list_option(args, i, "--cap-add", "--cap-add=", cap_add_list, cap_matched)) {
            return {ParseStatus::Error, std::nullopt};
        }
        if (cap_matched) {
            continue;
        }

        if (arg == "--verbose") {
            config.verbose = true;
            ++i;
        } else if (arg == "--new-session") {
            config.new_session = true;
            ++i;
        } else if (arg == "--no-new-privileges") {
            has_no_new_privs = true;
            ++i;
        } else if (arg == "--allow-new-privileges") {
            has_allow_new_privs = true;
            ++i;
        } else if (arg == "--no-seccomp") {
            has_no_seccomp = true;
            ++i;
        } else if (arg == "--stats") {
            has_stats = true;
            ++i;
        } else if (arg == "--stats-json") {
            has_stats_json = true;
            ++i;
        } else if (!arg.empty() && arg[0] == '-') {
            std::cerr << "catbox: неизвестный флаг '" << arg << "'\n";
            return {ParseStatus::Error, std::nullopt};
        } else {
            break;
        }
    }

    while (i < args.size()) {
        cli_command.emplace_back(args[i]);
        ++i;
    }

    if (!cli_command.empty() && cli_command[0].empty()) {
        std::cerr << "catbox: исполняемый файл команды контейнера не может быть пустой строкой\n";
        return {ParseStatus::Error, std::nullopt};
    }

    if (has_bundle && has_rootfs) {
        std::cerr << "catbox: флаги --bundle и --rootfs нельзя использовать одновременно\n";
        return {ParseStatus::Error, std::nullopt};
    }

    if (has_no_new_privs && has_allow_new_privs) {
        std::cerr << "catbox: флаги --no-new-privileges и --allow-new-privileges нельзя использовать одновременно\n";
        return {ParseStatus::Error, std::nullopt};
    }

    if (has_seccomp_file && has_no_seccomp) {
        std::cerr << "catbox: флаги --seccomp и --no-seccomp нельзя использовать одновременно\n";
        return {ParseStatus::Error, std::nullopt};
    }

    if (has_stats && has_stats_json) {
        std::cerr << "catbox: флаги --stats и --stats-json нельзя использовать одновременно\n";
        return {ParseStatus::Error, std::nullopt};
    }

    std::optional<OciSeccomp> cli_seccomp;
    if (has_seccomp_file) {
        try {
            cli_seccomp = load_seccomp_profile_file(std::filesystem::path(seccomp_file_path));
        } catch (const std::exception& e) {
            const std::string_view msg = e.what();
            if (starts_with(msg, "catbox:")) {
                std::cerr << msg << "\n";
            } else {
                std::cerr << "catbox: " << msg << "\n";
            }
            return {ParseStatus::Error, std::nullopt};
        }
    }

    const StatsOutputMode selected_stats_mode = has_stats
        ? StatsOutputMode::Text
        : (has_stats_json ? StatsOutputMode::Json : StatsOutputMode::None);

    if (has_bundle) {
        try {
            ContainerConfig bundle_config = load_oci_bundle(std::filesystem::path(bundle_path));
            if (has_hostname) {
                bundle_config.hostname = config.hostname;
            }
            if (has_id) {
                bundle_config.container_id = config.container_id;
            }
            if (cli_user.has_value()) {
                bundle_config.uid = cli_user->uid;
                bundle_config.gid = cli_user->gid;
            }
            if (cli_net.has_value()) {
                bundle_config.network_mode = *cli_net;
            }
            if (cli_memory.has_value()) {
                bundle_config.memory_limit_bytes = cli_memory;
            }
            if (cli_cpu.has_value()) {
                bundle_config.cpu_limit = cli_cpu;
            }
            if (cli_pids.has_value()) {
                bundle_config.pids_limit = cli_pids;
            }
            if (cli_shm_size.has_value()) {
                bundle_config.mount_dev_shm = true;
                bundle_config.shm_size_bytes = *cli_shm_size;
            }
            for (const OciRlimit& rl : cli_rlimits) {
                upsert_rlimit(bundle_config.rlimits, rl);
            }
            append_unique_paths(bundle_config.masked_paths, cli_mask_paths);
            append_unique_paths(bundle_config.readonly_paths, cli_readonly_paths);
            if (!cli_command.empty()) {
                bundle_config.command = std::move(cli_command);
            }
            bundle_config.capabilities = resolve_capability_sets(
                bundle_config.capabilities,
                cap_drop_list,
                cap_add_list
            );
            if (has_no_new_privs) {
                bundle_config.no_new_privileges = true;
            } else if (has_allow_new_privs) {
                bundle_config.no_new_privileges = false;
            }
            if (has_no_seccomp) {
                bundle_config.seccomp = std::nullopt;
            } else if (cli_seccomp.has_value()) {
                bundle_config.seccomp = std::move(cli_seccomp);
            }
            bundle_config.verbose = config.verbose;
            bundle_config.new_session = config.new_session;
            bundle_config.stats_mode = selected_stats_mode;
            return {ParseStatus::Ok, std::move(bundle_config)};
        } catch (const std::exception& e) {
            const std::string_view msg = e.what();
            if (starts_with(msg, "catbox:")) {
                std::cerr << msg << "\n";
            } else {
                std::cerr << "catbox: " << msg << "\n";
            }
            return {ParseStatus::Error, std::nullopt};
        }
    }

    if (config.rootfs_path.empty()) {
        std::cerr << "catbox: не указан обязательный параметр --rootfs <PATH>\n";
        return {ParseStatus::Error, std::nullopt};
    }

    if (cli_command.empty()) {
        std::cerr << "catbox: не указана команда для выполнения в контейнере\n";
        return {ParseStatus::Error, std::nullopt};
    }

    config.network_mode = cli_net.value_or(NetworkMode::Host);
    config.memory_limit_bytes = cli_memory;
    config.cpu_limit = cli_cpu;
    config.pids_limit = cli_pids;
    config.mount_dev_shm = true;
    config.shm_size_bytes = cli_shm_size.value_or(64ULL * 1024ULL * 1024ULL);
    config.rlimits = std::move(cli_rlimits);
    config.masked_paths = default_masked_paths();
    append_unique_paths(config.masked_paths, cli_mask_paths);
    config.readonly_paths = default_readonly_paths();
    append_unique_paths(config.readonly_paths, cli_readonly_paths);
    if (cli_user.has_value()) {
        config.uid = cli_user->uid;
        config.gid = cli_user->gid;
    }
    config.capabilities = resolve_capability_sets(std::nullopt, cap_drop_list, cap_add_list);
    config.no_new_privileges = !has_allow_new_privs;
    if (has_no_seccomp) {
        config.seccomp = std::nullopt;
    } else if (cli_seccomp.has_value()) {
        config.seccomp = std::move(cli_seccomp);
    } else {
        config.seccomp = default_seccomp_profile();
    }
    config.stats_mode = selected_stats_mode;
    config.command = std::move(cli_command);

    return {ParseStatus::Ok, std::move(config)};
}

SpecParseResult parse_spec_args(const std::vector<std::string_view>& args) {
    SpecOptions options;
    bool has_bundle = false;
    bool has_output = false;
    std::string_view bundle_path;
    std::string_view output_path;
    std::size_t i = 2;

    while (i < args.size()) {
        const std::string_view arg = args[i];

        if (arg == "--help" || arg == "-h") {
            return {ParseStatus::HelpRequested, std::nullopt};
        }

        std::string_view value;
        OptionMatch match = parse_short_or_long_option(args, i, "--bundle", "--bundle=", "-b", value);
        if (match == OptionMatch::MissingValue) {
            return {ParseStatus::Error, std::nullopt};
        }
        if (match == OptionMatch::Matched) {
            if (value.empty()) {
                std::cerr << "catbox: путь --bundle не может быть пустым\n";
                return {ParseStatus::Error, std::nullopt};
            }
            has_bundle = true;
            bundle_path = value;
            continue;
        }

        match = parse_short_or_long_option(args, i, "--output", "--output=", "-o", value);
        if (match == OptionMatch::MissingValue) {
            return {ParseStatus::Error, std::nullopt};
        }
        if (match == OptionMatch::Matched) {
            if (value.empty()) {
                std::cerr << "catbox: путь --output не может быть пустым\n";
                return {ParseStatus::Error, std::nullopt};
            }
            has_output = true;
            output_path = value;
            continue;
        }

        match = parse_value_option(args, i, "--rootfs", "--rootfs=", value);
        if (match == OptionMatch::MissingValue) {
            return {ParseStatus::Error, std::nullopt};
        }
        if (match == OptionMatch::Matched) {
            if (value.empty()) {
                std::cerr << "catbox: путь --rootfs не может быть пустым\n";
                return {ParseStatus::Error, std::nullopt};
            }
            options.rootfs_path = std::string(value);
            continue;
        }

        match = parse_value_option(args, i, "--hostname", "--hostname=", value);
        if (match == OptionMatch::MissingValue) {
            return {ParseStatus::Error, std::nullopt};
        }
        if (match == OptionMatch::Matched) {
            if (!is_valid_hostname(value)) {
                std::cerr << "catbox: недопустимое имя хоста '" << value
                          << "' (ожидается 1.." << HOST_NAME_MAX
                          << " символов [a-zA-Z0-9.-], без крайних '-' и '.' и без '..')\n";
                return {ParseStatus::Error, std::nullopt};
            }
            options.hostname = std::string(value);
            continue;
        }

        if (arg == "--force" || arg == "-f") {
            options.force = true;
            ++i;
        } else if (!arg.empty() && arg[0] == '-') {
            std::cerr << "catbox: неизвестный флаг '" << arg << "'\n";
            return {ParseStatus::Error, std::nullopt};
        } else {
            std::cerr << "catbox: подкоманда spec не принимает позиционные аргументы: '" << arg << "'\n";
            return {ParseStatus::Error, std::nullopt};
        }
    }

    if (has_bundle && has_output) {
        std::cerr << "catbox: флаги --bundle и --output нельзя использовать одновременно\n";
        return {ParseStatus::Error, std::nullopt};
    }

    if (has_bundle) {
        options.output_path = std::filesystem::path(bundle_path) / "config.json";
    } else if (has_output) {
        options.output_path = std::filesystem::path(output_path);
    }

    return {ParseStatus::Ok, std::move(options)};
}

}
