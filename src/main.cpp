#include "cli.hpp"
#include "isolation.hpp"
#include <exception>
#include <iostream>
#include <string_view>
#include <vector>

int main(int argc, char* argv[]) {
    std::vector<std::string_view> args;
    if (argc > 0 && argv != nullptr) {
        args.assign(argv, argv + argc);
    }

    if (args.size() < 2 || args[1] == "--help" || args[1] == "-h") {
        catbox::print_help();
        return 0;
    }

    if (args[1] == "--version" || args[1] == "-v") {
        catbox::print_version();
        return 0;
    }

    if (args[1] == "run") {
        const catbox::ParseResult parse_result = catbox::parse_run_args(args);
        if (parse_result.status == catbox::ParseStatus::HelpRequested) {
            catbox::print_run_help();
            return 0;
        }
        if (parse_result.status != catbox::ParseStatus::Ok || !parse_result.config.has_value()) {
            return 1;
        }

        if (!catbox::has_root_privileges()) {
            std::cerr << "Ошибка: Для запуска рантайма требуются права суперпользователя (root).\n"
                      << "Пожалуйста, используйте: sudo catbox ...\n";
            return 1;
        }

        try {
            return catbox::spawn_container_process(*parse_result.config);
        } catch (const std::exception& e) {
            std::cerr << "Ошибка: " << e.what() << "\n";
            return 1;
        }
    }

    std::cerr << "Ошибка: неизвестная команда '" << args[1] << "'. Используйте --help для справки.\n";
    return 1;
}
