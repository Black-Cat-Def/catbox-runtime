#include "cli.hpp"
#include <climits>
#include <cstddef>
#include <iostream>
#include <unistd.h>
#include <utility>

#ifndef HOST_NAME_MAX
#define HOST_NAME_MAX 64
#endif

namespace catbox {

namespace {

bool starts_with(std::string_view text, std::string_view prefix) {
    return text.size() >= prefix.size() && text.substr(0, prefix.size()) == prefix;
}

bool is_hostname_char(char ch) {
    return (ch >= 'a' && ch <= 'z') ||
           (ch >= 'A' && ch <= 'Z') ||
           (ch >= '0' && ch <= '9') ||
           ch == '-' ||
           ch == '.';
}

} // namespace

void print_help() {
    std::cout << "catbox — легковесный контейнерный рантайм на C++17 для Linux\n\n"
              << "Использование:\n"
              << "  catbox run [OPTIONS] --rootfs <PATH> [--] <COMMAND> [ARGS...]   Запуск процесса в контейнере\n"
              << "  catbox run --help, -h                                            Справка по команде run\n"
              << "  catbox --help, -h                                                Показать общую справку\n"
              << "  catbox --version, -v                                             Показать версию\n";
}

void print_run_help() {
    std::cout << "Использование:\n"
              << "  catbox run [OPTIONS] --rootfs <PATH> [--] <COMMAND> [ARGS...]\n\n"
              << "Обязательные параметры:\n"
              << "  --rootfs <PATH>, --rootfs=<PATH>       Путь к корневой файловой системе контейнера\n\n"
              << "Опции:\n"
              << "  --hostname <NAME>, --hostname=<NAME>   Имя хоста внутри контейнера (по умолчанию: catbox)\n"
              << "  --verbose                              Выводить диагностические логи рантайма в stderr\n"
              << "  --new-session                          Создать новую сессию терминала (setsid) в контейнере\n"
              << "  --help, -h                             Показать эту справку и выйти\n"
              << "  --                                     Конец флагов рантайма (далее идёт команда контейнера)\n";
}

void print_version() {
    std::cout << "catbox version 0.1.0 (C++17 Linux Container Runtime)\n";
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
        if (ch == '.' && prev == '.') {
            return false;
        }
        prev = ch;
    }

    return true;
}

ParseResult parse_run_args(const std::vector<std::string_view>& args) {
    ContainerConfig config;
    std::size_t i = 2;

    constexpr std::string_view kRootfsPrefix = "--rootfs=";
    constexpr std::string_view kHostnamePrefix = "--hostname=";

    while (i < args.size()) {
        const std::string_view arg = args[i];

        if (arg == "--help" || arg == "-h") {
            return {ParseStatus::HelpRequested, std::nullopt};
        }

        if (arg == "--") {
            ++i;
            break;
        }

        if (arg == "--rootfs" || starts_with(arg, kRootfsPrefix)) {
            std::string_view value;
            if (arg == "--rootfs") {
                if (i + 1 >= args.size()) {
                    std::cerr << "Ошибка: флаг --rootfs требует указания пути.\n";
                    return {ParseStatus::Error, std::nullopt};
                }
                value = args[i + 1];
                i += 2;
            } else {
                value = arg.substr(kRootfsPrefix.size());
                i += 1;
            }

            if (value.empty()) {
                std::cerr << "Ошибка: путь --rootfs не может быть пустым.\n";
                return {ParseStatus::Error, std::nullopt};
            }
            config.rootfs_path = std::string(value);
        } else if (arg == "--hostname" || starts_with(arg, kHostnamePrefix)) {
            std::string_view value;
            if (arg == "--hostname") {
                if (i + 1 >= args.size()) {
                    std::cerr << "Ошибка: флаг --hostname требует указания имени хоста.\n";
                    return {ParseStatus::Error, std::nullopt};
                }
                value = args[i + 1];
                i += 2;
            } else {
                value = arg.substr(kHostnamePrefix.size());
                i += 1;
            }

            if (!is_valid_hostname(value)) {
                std::cerr << "Ошибка: некорректное имя хоста '" << value
                          << "' (допустимо от 1 до " << HOST_NAME_MAX
                          << " символов: a-z, A-Z, 0-9, '-', '.').\n";
                return {ParseStatus::Error, std::nullopt};
            }
            config.hostname = std::string(value);
        } else if (arg == "--verbose") {
            config.verbose = true;
            ++i;
        } else if (arg == "--new-session") {
            config.new_session = true;
            ++i;
        } else if (!arg.empty() && arg[0] == '-') {
            std::cerr << "Ошибка: неизвестный флаг '" << arg << "'.\n";
            return {ParseStatus::Error, std::nullopt};
        } else {
            break;
        }
    }

    while (i < args.size()) {
        config.command.emplace_back(args[i]);
        ++i;
    }

    if (config.rootfs_path.empty()) {
        std::cerr << "Ошибка: не указан обязательный параметр --rootfs <PATH>.\n";
        return {ParseStatus::Error, std::nullopt};
    }

    if (config.command.empty()) {
        std::cerr << "Ошибка: не указана команда для запуска внутри контейнера.\n";
        return {ParseStatus::Error, std::nullopt};
    }

    return {ParseStatus::Ok, std::move(config)};
}

} // namespace catbox
