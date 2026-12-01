#include "cli.hpp"
#include "isolation.hpp"
#include "oci.hpp"
#include <exception>
#include <iostream>
#include <string_view>
#include <vector>

namespace {

void print_prefixed_error(const std::exception& err) {
    const std::string_view msg = err.what();
    constexpr std::string_view kPrefix = "catbox:";
    if (msg.size() >= kPrefix.size() && msg.substr(0, kPrefix.size()) == kPrefix) {
        std::cerr << msg << "\n";
    } else {
        std::cerr << "catbox: " << msg << "\n";
    }
}

}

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
            std::cerr << "catbox: недостаточные привилегии: для работы с пространствами имён и cgroups v2 требуется EUID 0\n"
                      << "Запустите команду с правами суперпользователя (например, через sudo).\n";
            return 1;
        }

        try {
            return catbox::spawn_container_process(*parse_result.config);
        } catch (const std::exception& e) {
            print_prefixed_error(e);
            return 1;
        }
    }

    if (args[1] == "spec") {
        const catbox::SpecParseResult parse_result = catbox::parse_spec_args(args);
        if (parse_result.status == catbox::ParseStatus::HelpRequested) {
            catbox::print_spec_help();
            return 0;
        }
        if (parse_result.status != catbox::ParseStatus::Ok || !parse_result.options.has_value()) {
            return 1;
        }

        try {
            catbox::OciSpec spec = catbox::default_oci_spec();
            spec.root.path = parse_result.options->rootfs_path;
            spec.hostname = parse_result.options->hostname;
            catbox::save_oci_spec_file(
                parse_result.options->output_path,
                spec,
                parse_result.options->force
            );
            std::cout << "Создан шаблон OCI-спецификации: "
                      << parse_result.options->output_path.string() << "\n";
            return 0;
        } catch (const std::exception& e) {
            print_prefixed_error(e);
            return 1;
        }
    }

    std::cerr << "catbox: неизвестная подкоманда '" << args[1] << "' (см. 'catbox --help')\n";
    return 1;
}
