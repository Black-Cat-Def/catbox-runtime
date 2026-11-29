#include "cgroup.hpp"
#include "cli.hpp"
#include "isolation.hpp"
#include "sync.hpp"

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {

std::size_t g_passed = 0;
std::size_t g_failed = 0;

void expect(bool condition, const char* expr, int line) {
    if (condition) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] строка " << line << ": проверка не пройдена (" << expr << ")\n";
    }
}

#define CATBOX_EXPECT(cond) expect((cond), #cond, __LINE__)

class CerrCapture {
public:
    CerrCapture() : old_buf_(std::cerr.rdbuf(buffer_.rdbuf())) {}
    ~CerrCapture() {
        std::cerr.rdbuf(old_buf_);
    }

    CerrCapture(const CerrCapture&) = delete;
    CerrCapture& operator=(const CerrCapture&) = delete;

    std::string str() const {
        return buffer_.str();
    }

private:
    std::ostringstream buffer_;
    std::streambuf* old_buf_ = nullptr;
};

class TempFileGuard {
public:
    explicit TempFileGuard(std::filesystem::path file_path) : path_(std::move(file_path)) {}
    ~TempFileGuard() {
        std::error_code ec;
        std::filesystem::remove(path_, ec);
    }

    TempFileGuard(const TempFileGuard&) = delete;
    TempFileGuard& operator=(const TempFileGuard&) = delete;

    const std::filesystem::path& path() const noexcept {
        return path_;
    }

private:
    std::filesystem::path path_;
};

class TempDirGuard {
public:
    explicit TempDirGuard(std::filesystem::path dir_path) : path_(std::move(dir_path)) {}
    ~TempDirGuard() {
        std::error_code ec;
        std::filesystem::remove_all(path_, ec);
    }

    TempDirGuard(const TempDirGuard&) = delete;
    TempDirGuard& operator=(const TempDirGuard&) = delete;

    const std::filesystem::path& path() const noexcept {
        return path_;
    }

private:
    std::filesystem::path path_;
};

void test_hostname_validation() {
    CATBOX_EXPECT(catbox::is_valid_hostname("catbox"));
    CATBOX_EXPECT(catbox::is_valid_hostname("my-box-01"));
    CATBOX_EXPECT(catbox::is_valid_hostname("a"));
    CATBOX_EXPECT(catbox::is_valid_hostname("node1.local"));
    CATBOX_EXPECT(catbox::is_valid_hostname(std::string(std::size_t{64}, 'a')));

    CATBOX_EXPECT(!catbox::is_valid_hostname(""));
    CATBOX_EXPECT(!catbox::is_valid_hostname(std::string(std::size_t{65}, 'a')));
    CATBOX_EXPECT(!catbox::is_valid_hostname("-leading"));
    CATBOX_EXPECT(!catbox::is_valid_hostname("trailing-"));
    CATBOX_EXPECT(!catbox::is_valid_hostname(".leading"));
    CATBOX_EXPECT(!catbox::is_valid_hostname("trailing."));
    CATBOX_EXPECT(!catbox::is_valid_hostname("double..dot"));
    CATBOX_EXPECT(!catbox::is_valid_hostname("bad_name"));
    CATBOX_EXPECT(!catbox::is_valid_hostname("bad name"));
    CATBOX_EXPECT(!catbox::is_valid_hostname("bad/name"));
}

void test_container_id_validation() {
    CATBOX_EXPECT(catbox::is_valid_container_id("cg-1"));
    CATBOX_EXPECT(catbox::is_valid_container_id("box_01.test"));
    CATBOX_EXPECT(catbox::is_valid_container_id("a"));
    CATBOX_EXPECT(catbox::is_valid_container_id(std::string(std::size_t{64}, 'a')));

    CATBOX_EXPECT(!catbox::is_valid_container_id(""));
    CATBOX_EXPECT(!catbox::is_valid_container_id(std::string(std::size_t{65}, 'a')));
    CATBOX_EXPECT(!catbox::is_valid_container_id(".bad"));
    CATBOX_EXPECT(!catbox::is_valid_container_id("-bad"));
    CATBOX_EXPECT(!catbox::is_valid_container_id("a..b"));
    CATBOX_EXPECT(!catbox::is_valid_container_id("a/b"));
    CATBOX_EXPECT(!catbox::is_valid_container_id("bad id"));
}

void test_memory_limit_parsing() {
    CATBOX_EXPECT(catbox::parse_memory_limit("4096") == std::uint64_t{4096});
    CATBOX_EXPECT(catbox::parse_memory_limit("8192B") == std::uint64_t{8192});
    CATBOX_EXPECT(catbox::parse_memory_limit("64K") == std::uint64_t{64} * 1024U);
    CATBOX_EXPECT(catbox::parse_memory_limit("64kb") == std::uint64_t{64} * 1024U);
    CATBOX_EXPECT(catbox::parse_memory_limit("64KiB") == std::uint64_t{64} * 1024U);
    CATBOX_EXPECT(catbox::parse_memory_limit("128M") == std::uint64_t{128} * 1024U * 1024U);
    CATBOX_EXPECT(catbox::parse_memory_limit("128m") == std::uint64_t{128} * 1024U * 1024U);
    CATBOX_EXPECT(catbox::parse_memory_limit("1G") == std::uint64_t{1024} * 1024U * 1024U);

    CATBOX_EXPECT(!catbox::parse_memory_limit("").has_value());
    CATBOX_EXPECT(!catbox::parse_memory_limit("0").has_value());
    CATBOX_EXPECT(!catbox::parse_memory_limit("0M").has_value());
    CATBOX_EXPECT(!catbox::parse_memory_limit("4095").has_value());
    CATBOX_EXPECT(!catbox::parse_memory_limit("-64M").has_value());
    CATBOX_EXPECT(!catbox::parse_memory_limit("64X").has_value());
    CATBOX_EXPECT(!catbox::parse_memory_limit("64MBB").has_value());
    CATBOX_EXPECT(!catbox::parse_memory_limit("abc").has_value());
    CATBOX_EXPECT(!catbox::parse_memory_limit("99999999999999999999999G").has_value());
    CATBOX_EXPECT(!catbox::parse_memory_limit("18446744073709551616").has_value());
}

void test_cpu_limit_parsing() {
    {
        const std::optional<catbox::CpuLimit> res = catbox::parse_cpu_limit("0.01");
        CATBOX_EXPECT(res.has_value());
        if (res.has_value()) {
            CATBOX_EXPECT(res->quota_us == std::uint64_t{1000});
            CATBOX_EXPECT(res->period_us == std::uint64_t{100000});
        }
    }
    {
        const std::optional<catbox::CpuLimit> res = catbox::parse_cpu_limit("0.25");
        CATBOX_EXPECT(res.has_value());
        if (res.has_value()) {
            CATBOX_EXPECT(res->quota_us == std::uint64_t{25000});
            CATBOX_EXPECT(res->period_us == std::uint64_t{100000});
        }
    }
    {
        const std::optional<catbox::CpuLimit> res = catbox::parse_cpu_limit("0.5");
        CATBOX_EXPECT(res.has_value());
        if (res.has_value()) {
            CATBOX_EXPECT(res->quota_us == std::uint64_t{50000});
            CATBOX_EXPECT(res->period_us == std::uint64_t{100000});
        }
    }
    {
        const std::optional<catbox::CpuLimit> res = catbox::parse_cpu_limit("0.500000");
        CATBOX_EXPECT(res.has_value());
        if (res.has_value()) {
            CATBOX_EXPECT(res->quota_us == std::uint64_t{50000});
            CATBOX_EXPECT(res->period_us == std::uint64_t{100000});
        }
    }
    {
        const std::optional<catbox::CpuLimit> res = catbox::parse_cpu_limit("1");
        CATBOX_EXPECT(res.has_value());
        if (res.has_value()) {
            CATBOX_EXPECT(res->quota_us == std::uint64_t{100000});
            CATBOX_EXPECT(res->period_us == std::uint64_t{100000});
        }
    }
    {
        const std::optional<catbox::CpuLimit> res = catbox::parse_cpu_limit("1.0");
        CATBOX_EXPECT(res.has_value());
        if (res.has_value()) {
            CATBOX_EXPECT(res->quota_us == std::uint64_t{100000});
            CATBOX_EXPECT(res->period_us == std::uint64_t{100000});
        }
    }
    {
        const std::optional<catbox::CpuLimit> res = catbox::parse_cpu_limit("2.5");
        CATBOX_EXPECT(res.has_value());
        if (res.has_value()) {
            CATBOX_EXPECT(res->quota_us == std::uint64_t{250000});
            CATBOX_EXPECT(res->period_us == std::uint64_t{100000});
        }
    }

    CATBOX_EXPECT(!catbox::parse_cpu_limit("").has_value());
    CATBOX_EXPECT(!catbox::parse_cpu_limit("0").has_value());
    CATBOX_EXPECT(!catbox::parse_cpu_limit("0.0").has_value());
    CATBOX_EXPECT(!catbox::parse_cpu_limit("0.009").has_value());
    CATBOX_EXPECT(!catbox::parse_cpu_limit("-0.5").has_value());
    CATBOX_EXPECT(!catbox::parse_cpu_limit("+1").has_value());
    CATBOX_EXPECT(!catbox::parse_cpu_limit(".5").has_value());
    CATBOX_EXPECT(!catbox::parse_cpu_limit("1.").has_value());
    CATBOX_EXPECT(!catbox::parse_cpu_limit("1.2.3").has_value());
    CATBOX_EXPECT(!catbox::parse_cpu_limit("0.123456").has_value());
    CATBOX_EXPECT(!catbox::parse_cpu_limit("abc").has_value());
    CATBOX_EXPECT(!catbox::parse_cpu_limit("9999999").has_value());
}

void test_pids_limit_parsing() {
    CATBOX_EXPECT(catbox::parse_pids_limit("1") == std::uint64_t{1});
    CATBOX_EXPECT(catbox::parse_pids_limit("64") == std::uint64_t{64});
    CATBOX_EXPECT(catbox::parse_pids_limit("4194304") == std::uint64_t{4194304});

    CATBOX_EXPECT(!catbox::parse_pids_limit("").has_value());
    CATBOX_EXPECT(!catbox::parse_pids_limit("0").has_value());
    CATBOX_EXPECT(!catbox::parse_pids_limit("-1").has_value());
    CATBOX_EXPECT(!catbox::parse_pids_limit("+10").has_value());
    CATBOX_EXPECT(!catbox::parse_pids_limit("10a").has_value());
    CATBOX_EXPECT(!catbox::parse_pids_limit("4194305").has_value());
    CATBOX_EXPECT(!catbox::parse_pids_limit("99999999999999999999").has_value());
}

void test_cli_parsing_valid() {
    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--rootfs", "/tmp/rootfs", "/bin/sh", "-c", "echo ok"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.config.has_value());
        if (res.config.has_value()) {
            CATBOX_EXPECT(res.config->rootfs_path == "/tmp/rootfs");
            CATBOX_EXPECT(res.config->hostname == "catbox");
            CATBOX_EXPECT(res.config->container_id.empty());
            CATBOX_EXPECT(!res.config->memory_limit_bytes.has_value());
            CATBOX_EXPECT(!res.config->cpu_limit.has_value());
            CATBOX_EXPECT(!res.config->pids_limit.has_value());
            CATBOX_EXPECT(!res.config->verbose);
            CATBOX_EXPECT(!res.config->new_session);
            CATBOX_EXPECT(res.config->command.size() == 3);
            CATBOX_EXPECT(res.config->command[0] == "/bin/sh");
            CATBOX_EXPECT(res.config->command[1] == "-c");
            CATBOX_EXPECT(res.config->command[2] == "echo ok");
        }
    }

    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--rootfs=/var/rootfs", "--hostname=box-1", "--id=cg_box.1",
            "--memory=128MiB", "--cpu=0.5", "--pids=64", "--verbose", "--new-session", "/bin/true"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.config.has_value());
        if (res.config.has_value()) {
            CATBOX_EXPECT(res.config->rootfs_path == "/var/rootfs");
            CATBOX_EXPECT(res.config->hostname == "box-1");
            CATBOX_EXPECT(res.config->container_id == "cg_box.1");
            CATBOX_EXPECT(res.config->memory_limit_bytes == std::uint64_t{128} * 1024U * 1024U);
            CATBOX_EXPECT(res.config->cpu_limit.has_value());
            if (res.config->cpu_limit.has_value()) {
                CATBOX_EXPECT(res.config->cpu_limit->quota_us == std::uint64_t{50000});
                CATBOX_EXPECT(res.config->cpu_limit->period_us == std::uint64_t{100000});
            }
            CATBOX_EXPECT(res.config->pids_limit == std::uint64_t{64});
            CATBOX_EXPECT(res.config->verbose);
            CATBOX_EXPECT(res.config->new_session);
            CATBOX_EXPECT(res.config->command.size() == 1);
            CATBOX_EXPECT(res.config->command[0] == "/bin/true");
        }
    }

    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--rootfs", "/tmp/rootfs", "--id", "my-cg", "--memory", "64M",
            "--cpu", "1.5", "--pids", "128", "--", "--verbose", "-c"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.config.has_value());
        if (res.config.has_value()) {
            CATBOX_EXPECT(res.config->container_id == "my-cg");
            CATBOX_EXPECT(res.config->memory_limit_bytes == std::uint64_t{64} * 1024U * 1024U);
            CATBOX_EXPECT(res.config->cpu_limit.has_value());
            if (res.config->cpu_limit.has_value()) {
                CATBOX_EXPECT(res.config->cpu_limit->quota_us == std::uint64_t{150000});
                CATBOX_EXPECT(res.config->cpu_limit->period_us == std::uint64_t{100000});
            }
            CATBOX_EXPECT(res.config->pids_limit == std::uint64_t{128});
            CATBOX_EXPECT(!res.config->verbose);
            CATBOX_EXPECT(res.config->command.size() == 2);
            CATBOX_EXPECT(res.config->command[0] == "--verbose");
            CATBOX_EXPECT(res.config->command[1] == "-c");
        }
    }

    {
        const std::vector<std::string_view> args{"catbox", "run", "--help"};
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::HelpRequested);
        CATBOX_EXPECT(!res.config.has_value());
    }

    {
        const std::vector<std::string_view> args{"catbox", "run", "--rootfs", "/tmp/r", "-h"};
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::HelpRequested);
        CATBOX_EXPECT(!res.config.has_value());
    }
}

void test_cli_parsing_errors() {
    const std::vector<std::vector<std::string_view>> invalid_cases{
        {"catbox", "run", "/bin/sh"},
        {"catbox", "run", "--rootfs"},
        {"catbox", "run", "--rootfs=", "/bin/sh"},
        {"catbox", "run", "--rootfs", "", "/bin/sh"},
        {"catbox", "run", "--rootfs", "/tmp/r", "--hostname"},
        {"catbox", "run", "--rootfs", "/tmp/r", "--hostname", "", "/bin/sh"},
        {"catbox", "run", "--rootfs", "/tmp/r", "--hostname=-bad", "/bin/sh"},
        {"catbox", "run", "--rootfs", "/tmp/r", "--id"},
        {"catbox", "run", "--rootfs", "/tmp/r", "--id=", "/bin/sh"},
        {"catbox", "run", "--rootfs", "/tmp/r", "--id=.bad", "/bin/sh"},
        {"catbox", "run", "--rootfs", "/tmp/r", "--memory"},
        {"catbox", "run", "--rootfs", "/tmp/r", "--memory=", "/bin/sh"},
        {"catbox", "run", "--rootfs", "/tmp/r", "--memory", "0", "/bin/sh"},
        {"catbox", "run", "--rootfs", "/tmp/r", "--memory", "100", "/bin/sh"},
        {"catbox", "run", "--rootfs", "/tmp/r", "--memory", "12X", "/bin/sh"},
        {"catbox", "run", "--rootfs", "/tmp/r", "--cpu"},
        {"catbox", "run", "--rootfs", "/tmp/r", "--cpu=", "/bin/sh"},
        {"catbox", "run", "--rootfs", "/tmp/r", "--cpu", "0", "/bin/sh"},
        {"catbox", "run", "--rootfs", "/tmp/r", "--cpu", "0.001", "/bin/sh"},
        {"catbox", "run", "--rootfs", "/tmp/r", "--cpu", "-1", "/bin/sh"},
        {"catbox", "run", "--rootfs", "/tmp/r", "--cpu", "abc", "/bin/sh"},
        {"catbox", "run", "--rootfs", "/tmp/r", "--pids"},
        {"catbox", "run", "--rootfs", "/tmp/r", "--pids=", "/bin/sh"},
        {"catbox", "run", "--rootfs", "/tmp/r", "--pids", "0", "/bin/sh"},
        {"catbox", "run", "--rootfs", "/tmp/r", "--pids", "-5", "/bin/sh"},
        {"catbox", "run", "--rootfs", "/tmp/r", "--pids", "abc", "/bin/sh"},
        {"catbox", "run", "--rootfs", "/tmp/r", "--unknown-flag", "/bin/sh"},
        {"catbox", "run", "--rootfs", "/tmp/r"},
        {"catbox", "run", "--rootfs", "/tmp/r", "--"},
    };

    for (const auto& args : invalid_cases) {
        CerrCapture capture;
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Error);
        CATBOX_EXPECT(!res.config.has_value());
        CATBOX_EXPECT(!capture.str().empty());
    }
}

void test_sync_pipe() {
    {
        catbox::SyncPipe sync_pipe;
        const int read_flags = ::fcntl(sync_pipe.read_fd(), F_GETFD);
        const int write_flags = ::fcntl(sync_pipe.write_fd(), F_GETFD);
        CATBOX_EXPECT(read_flags >= 0 && (read_flags & FD_CLOEXEC) != 0);
        CATBOX_EXPECT(write_flags >= 0 && (write_flags & FD_CLOEXEC) != 0);

        catbox::SyncPipe moved_pipe(std::move(sync_pipe));
        CATBOX_EXPECT(sync_pipe.read_fd() == -1);
        CATBOX_EXPECT(sync_pipe.write_fd() == -1);
        CATBOX_EXPECT(moved_pipe.read_fd() >= 0);
        CATBOX_EXPECT(moved_pipe.write_fd() >= 0);

        moved_pipe.notify_proceed();
        moved_pipe.wait_proceed();
    }

    {
        catbox::SyncPipe sync_pipe;
        sync_pipe.close_write();
        bool threw = false;
        try {
            sync_pipe.wait_proceed();
        } catch (const std::runtime_error&) {
            threw = true;
        }
        CATBOX_EXPECT(threw);
    }

    {
        catbox::SyncPipe sync_pipe;
        const pid_t child_pid = ::fork();
        CATBOX_EXPECT(child_pid >= 0);

        if (child_pid == 0) {
            sync_pipe.close_write();
            try {
                sync_pipe.wait_proceed();
                ::_exit(0);
            } catch (...) {
                ::_exit(2);
            }
        }

        if (child_pid > 0) {
            sync_pipe.close_read();
            sync_pipe.notify_proceed();
            sync_pipe.close_write();

            int child_status = 0;
            pid_t waited = -1;
            do {
                waited = ::waitpid(child_pid, &child_status, 0);
            } while (waited < 0 && errno == EINTR);

            CATBOX_EXPECT(waited == child_pid);
            CATBOX_EXPECT(WIFEXITED(child_status) && WEXITSTATUS(child_status) == 0);
        }
    }
}

void test_cgroup_manager() {
    const std::filesystem::path tmp_root =
        std::filesystem::temp_directory_path() /
        ("catbox_cg_test_" + std::to_string(static_cast<long>(::getpid())));
    std::filesystem::create_directories(tmp_root);
    TempDirGuard dir_guard(tmp_root);

    {
        bool threw_magic = false;
        try {
            catbox::CgroupManager cg("t1", false, tmp_root, true);
        } catch (const std::runtime_error&) {
            threw_magic = true;
        }
        CATBOX_EXPECT(threw_magic);
    }

    const std::filesystem::path expected_dir = tmp_root / "catbox" / "box-1";
    {
        catbox::CgroupManager cg("box-1", false, tmp_root, false);
        CATBOX_EXPECT(cg.path() == expected_dir);
        CATBOX_EXPECT(std::filesystem::is_directory(expected_dir));

        const std::filesystem::path procs_file = expected_dir / "cgroup.procs";
        {
            std::ofstream procs_out(procs_file);
        }

        cg.attach_process(4242);

        std::ifstream procs_in(procs_file);
        const std::string content(
            (std::istreambuf_iterator<char>(procs_in)),
            std::istreambuf_iterator<char>()
        );
        CATBOX_EXPECT(content == "4242\n");

        bool threw_duplicate = false;
        try {
            catbox::CgroupManager dup("box-1", false, tmp_root, false);
        } catch (const std::runtime_error&) {
            threw_duplicate = true;
        }
        CATBOX_EXPECT(threw_duplicate);

        std::error_code ec;
        std::filesystem::remove(procs_file, ec);
    }

    CATBOX_EXPECT(!std::filesystem::exists(expected_dir));
    CATBOX_EXPECT(std::filesystem::is_directory(tmp_root / "catbox"));
}

void test_cgroup_controller_parsing() {
    CATBOX_EXPECT(catbox::parse_cgroup_controllers("").empty());
    CATBOX_EXPECT(catbox::parse_cgroup_controllers("   \t\n\r  ").empty());

    const std::vector<std::string> parsed = catbox::parse_cgroup_controllers(
        "cpuset  cpu\tio\nmemory\r\npids cpu memory\n"
    );
    CATBOX_EXPECT(parsed.size() == 5);
    if (parsed.size() == 5) {
        CATBOX_EXPECT(parsed[0] == "cpuset");
        CATBOX_EXPECT(parsed[1] == "cpu");
        CATBOX_EXPECT(parsed[2] == "io");
        CATBOX_EXPECT(parsed[3] == "memory");
        CATBOX_EXPECT(parsed[4] == "pids");
    }
}

void test_cgroup_controller_delegation() {
    const std::filesystem::path tmp_root =
        std::filesystem::temp_directory_path() /
        ("catbox_cg_ctrl_test_" + std::to_string(static_cast<long>(::getpid())));
    std::filesystem::create_directories(tmp_root / "catbox");
    TempDirGuard dir_guard(tmp_root);

    {
        std::ofstream out(tmp_root / "cgroup.controllers");
        out << "cpuset cpu io memory pids\n";
    }
    {
        std::ofstream out(tmp_root / "cgroup.subtree_control");
        out << "memory pids\n";
    }
    {
        std::ofstream out(tmp_root / "catbox" / "cgroup.controllers");
        out << "memory pids\n";
    }
    {
        std::ofstream out(tmp_root / "catbox" / "cgroup.subtree_control");
        out << "memory\n";
    }

    const std::filesystem::path leaf_dir = tmp_root / "catbox" / "ctrl-box";
    {
        catbox::CgroupManager cg("ctrl-box", false, tmp_root, false);
        CATBOX_EXPECT(cg.has_controller("memory"));
        CATBOX_EXPECT(cg.has_controller("pids"));
        CATBOX_EXPECT(!cg.has_controller("cpu"));
        CATBOX_EXPECT(cg.controllers().size() == 2);

        const catbox::CgroupControllerStatus ctrl_status = cg.controller_status();
        CATBOX_EXPECT(ctrl_status.memory);
        CATBOX_EXPECT(ctrl_status.pids);
        CATBOX_EXPECT(!ctrl_status.cpu);

        bool memory_ok = true;
        try {
            cg.require_controller("memory");
        } catch (const std::runtime_error&) {
            memory_ok = false;
        }
        CATBOX_EXPECT(memory_ok);

        bool cpu_threw = false;
        try {
            cg.require_controller("cpu");
        } catch (const std::runtime_error&) {
            cpu_threw = true;
        }
        CATBOX_EXPECT(cpu_threw);
    }

    CATBOX_EXPECT(!std::filesystem::exists(leaf_dir));

    {
        std::ifstream root_sub(tmp_root / "cgroup.subtree_control");
        const std::string root_sub_text(
            (std::istreambuf_iterator<char>(root_sub)),
            std::istreambuf_iterator<char>()
        );
        CATBOX_EXPECT(root_sub_text.rfind("+cpu", 0) == 0);
    }
    {
        std::ifstream parent_sub(tmp_root / "catbox" / "cgroup.subtree_control");
        const std::string parent_sub_text(
            (std::istreambuf_iterator<char>(parent_sub)),
            std::istreambuf_iterator<char>()
        );
        CATBOX_EXPECT(parent_sub_text.rfind("+pids", 0) == 0);
    }
}

void test_cgroup_memory_limit() {
    {
        const std::filesystem::path tmp_root =
            std::filesystem::temp_directory_path() /
            ("catbox_cg_mem_test_" + std::to_string(static_cast<long>(::getpid())));
        std::filesystem::create_directories(tmp_root / "catbox");
        TempDirGuard dir_guard(tmp_root);

        {
            std::ofstream out(tmp_root / "catbox" / "cgroup.controllers");
            out << "memory pids\n";
        }
        {
            std::ofstream out(tmp_root / "catbox" / "cgroup.subtree_control");
            out << "memory pids\n";
        }

        const std::filesystem::path leaf_dir = tmp_root / "catbox" / "mem-box";
        {
            catbox::CgroupManager cg("mem-box", false, tmp_root, false);
            const std::filesystem::path mem_max = cg.path() / "memory.max";
            {
                std::ofstream out(mem_max);
            }

            cg.set_memory_limit(std::uint64_t{64} * 1024U * 1024U);

            {
                std::ifstream mem_in(mem_max);
                const std::string mem_text(
                    (std::istreambuf_iterator<char>(mem_in)),
                    std::istreambuf_iterator<char>()
                );
                CATBOX_EXPECT(mem_text == "67108864\n");
            }

            const long raw_ps = ::sysconf(_SC_PAGESIZE);
            const std::uint64_t page_size = raw_ps > 0
                ? static_cast<std::uint64_t>(raw_ps)
                : std::uint64_t{4096};

            {
                std::ofstream out(mem_max, std::ios::trunc);
            }
            cg.set_memory_limit(page_size + std::uint64_t{100});
            {
                std::ifstream mem_in(mem_max);
                const std::string mem_text(
                    (std::istreambuf_iterator<char>(mem_in)),
                    std::istreambuf_iterator<char>()
                );
                CATBOX_EXPECT(mem_text == (std::to_string(page_size) + "\n"));
            }

            bool threw_small = false;
            try {
                cg.set_memory_limit(page_size - std::uint64_t{1});
            } catch (const std::runtime_error&) {
                threw_small = true;
            }
            CATBOX_EXPECT(threw_small);

            std::error_code ec;
            std::filesystem::remove(mem_max, ec);
        }
        CATBOX_EXPECT(!std::filesystem::exists(leaf_dir));
    }

    {
        const std::filesystem::path tmp_root =
            std::filesystem::temp_directory_path() /
            ("catbox_cg_nomem_test_" + std::to_string(static_cast<long>(::getpid())));
        std::filesystem::create_directories(tmp_root / "catbox");
        TempDirGuard dir_guard(tmp_root);

        {
            std::ofstream out(tmp_root / "catbox" / "cgroup.controllers");
            out << "pids\n";
        }
        {
            std::ofstream out(tmp_root / "catbox" / "cgroup.subtree_control");
            out << "pids\n";
        }

        catbox::CgroupManager cg("nomem-box", false, tmp_root, false);
        bool threw_missing_ctrl = false;
        try {
            cg.set_memory_limit(std::uint64_t{64} * 1024U * 1024U);
        } catch (const std::runtime_error&) {
            threw_missing_ctrl = true;
        }
        CATBOX_EXPECT(threw_missing_ctrl);
    }
}

void test_cgroup_cpu_limit() {
    {
        const std::filesystem::path tmp_root =
            std::filesystem::temp_directory_path() /
            ("catbox_cg_cpu_test_" + std::to_string(static_cast<long>(::getpid())));
        std::filesystem::create_directories(tmp_root / "catbox");
        TempDirGuard dir_guard(tmp_root);

        {
            std::ofstream out(tmp_root / "catbox" / "cgroup.controllers");
            out << "cpu memory\n";
        }
        {
            std::ofstream out(tmp_root / "catbox" / "cgroup.subtree_control");
            out << "cpu memory\n";
        }

        const std::filesystem::path leaf_dir = tmp_root / "catbox" / "cpu-box";
        {
            catbox::CgroupManager cg("cpu-box", false, tmp_root, false);
            const std::filesystem::path cpu_max = cg.path() / "cpu.max";
            {
                std::ofstream out(cpu_max);
            }

            cg.set_cpu_limit(std::uint64_t{50000}, std::uint64_t{100000});

            std::ifstream cpu_in(cpu_max);
            const std::string cpu_text(
                (std::istreambuf_iterator<char>(cpu_in)),
                std::istreambuf_iterator<char>()
            );
            CATBOX_EXPECT(cpu_text == "50000 100000\n");

            bool threw_small_quota = false;
            try {
                cg.set_cpu_limit(std::uint64_t{500}, std::uint64_t{100000});
            } catch (const std::runtime_error&) {
                threw_small_quota = true;
            }
            CATBOX_EXPECT(threw_small_quota);

            bool threw_small_period = false;
            try {
                cg.set_cpu_limit(std::uint64_t{50000}, std::uint64_t{500});
            } catch (const std::runtime_error&) {
                threw_small_period = true;
            }
            CATBOX_EXPECT(threw_small_period);

            bool threw_large_period = false;
            try {
                cg.set_cpu_limit(std::uint64_t{50000}, std::uint64_t{2000000});
            } catch (const std::runtime_error&) {
                threw_large_period = true;
            }
            CATBOX_EXPECT(threw_large_period);

            std::error_code ec;
            std::filesystem::remove(cpu_max, ec);
        }
        CATBOX_EXPECT(!std::filesystem::exists(leaf_dir));
    }

    {
        const std::filesystem::path tmp_root =
            std::filesystem::temp_directory_path() /
            ("catbox_cg_nocpu_test_" + std::to_string(static_cast<long>(::getpid())));
        std::filesystem::create_directories(tmp_root / "catbox");
        TempDirGuard dir_guard(tmp_root);

        {
            std::ofstream out(tmp_root / "catbox" / "cgroup.controllers");
            out << "memory\n";
        }
        {
            std::ofstream out(tmp_root / "catbox" / "cgroup.subtree_control");
            out << "memory\n";
        }

        catbox::CgroupManager cg("nocpu-box", false, tmp_root, false);
        bool threw_missing_ctrl = false;
        try {
            cg.set_cpu_limit(std::uint64_t{50000}, std::uint64_t{100000});
        } catch (const std::runtime_error&) {
            threw_missing_ctrl = true;
        }
        CATBOX_EXPECT(threw_missing_ctrl);
    }
}

void test_cgroup_pids_limit() {
    {
        const std::filesystem::path tmp_root =
            std::filesystem::temp_directory_path() /
            ("catbox_cg_pids_test_" + std::to_string(static_cast<long>(::getpid())));
        std::filesystem::create_directories(tmp_root / "catbox");
        TempDirGuard dir_guard(tmp_root);

        {
            std::ofstream out(tmp_root / "catbox" / "cgroup.controllers");
            out << "pids memory\n";
        }
        {
            std::ofstream out(tmp_root / "catbox" / "cgroup.subtree_control");
            out << "pids memory\n";
        }

        const std::filesystem::path leaf_dir = tmp_root / "catbox" / "pids-box";
        {
            catbox::CgroupManager cg("pids-box", false, tmp_root, false);
            const std::filesystem::path pids_max = cg.path() / "pids.max";
            {
                std::ofstream out(pids_max);
            }

            cg.set_pids_limit(std::uint64_t{64});

            std::ifstream pids_in(pids_max);
            const std::string pids_text(
                (std::istreambuf_iterator<char>(pids_in)),
                std::istreambuf_iterator<char>()
            );
            CATBOX_EXPECT(pids_text == "64\n");

            bool threw_zero = false;
            try {
                cg.set_pids_limit(std::uint64_t{0});
            } catch (const std::runtime_error&) {
                threw_zero = true;
            }
            CATBOX_EXPECT(threw_zero);

            bool threw_too_large = false;
            try {
                cg.set_pids_limit(std::uint64_t{4194305});
            } catch (const std::runtime_error&) {
                threw_too_large = true;
            }
            CATBOX_EXPECT(threw_too_large);

            std::error_code ec;
            std::filesystem::remove(pids_max, ec);
        }
        CATBOX_EXPECT(!std::filesystem::exists(leaf_dir));
    }

    {
        const std::filesystem::path tmp_root =
            std::filesystem::temp_directory_path() /
            ("catbox_cg_nopids_test_" + std::to_string(static_cast<long>(::getpid())));
        std::filesystem::create_directories(tmp_root / "catbox");
        TempDirGuard dir_guard(tmp_root);

        {
            std::ofstream out(tmp_root / "catbox" / "cgroup.controllers");
            out << "memory\n";
        }
        {
            std::ofstream out(tmp_root / "catbox" / "cgroup.subtree_control");
            out << "memory\n";
        }

        catbox::CgroupManager cg("nopids-box", false, tmp_root, false);
        bool threw_missing_ctrl = false;
        try {
            cg.set_pids_limit(std::uint64_t{64});
        } catch (const std::runtime_error&) {
            threw_missing_ctrl = true;
        }
        CATBOX_EXPECT(threw_missing_ctrl);
    }
}

void test_spawn_validation() {
    {
        catbox::ContainerConfig cfg;
        cfg.rootfs_path = "/";
        cfg.command = {"/bin/true"};
        bool threw = false;
        try {
            (void)catbox::spawn_container_process(cfg);
        } catch (const std::runtime_error&) {
            threw = true;
        }
        CATBOX_EXPECT(threw);
    }

    {
        catbox::ContainerConfig cfg;
        cfg.rootfs_path = "/nonexistent/catbox/rootfs/path_for_test";
        cfg.command = {"/bin/true"};
        bool threw = false;
        try {
            (void)catbox::spawn_container_process(cfg);
        } catch (const std::runtime_error&) {
            threw = true;
        }
        CATBOX_EXPECT(threw);
    }

    {
        const std::filesystem::path file_path =
            std::filesystem::temp_directory_path() /
            ("catbox_test_not_a_dir_" + std::to_string(static_cast<long>(::getpid())));
        {
            std::ofstream out(file_path);
            out << "test\n";
        }
        TempFileGuard guard(file_path);

        catbox::ContainerConfig cfg;
        cfg.rootfs_path = guard.path().string();
        cfg.command = {"/bin/true"};
        bool threw = false;
        try {
            (void)catbox::spawn_container_process(cfg);
        } catch (const std::runtime_error&) {
            threw = true;
        }
        CATBOX_EXPECT(threw);
    }
}

}

int main() {
    test_hostname_validation();
    test_container_id_validation();
    test_memory_limit_parsing();
    test_cpu_limit_parsing();
    test_pids_limit_parsing();
    test_cli_parsing_valid();
    test_cli_parsing_errors();
    test_sync_pipe();
    test_cgroup_manager();
    test_cgroup_controller_parsing();
    test_cgroup_controller_delegation();
    test_cgroup_memory_limit();
    test_cgroup_cpu_limit();
    test_cgroup_pids_limit();
    test_spawn_validation();

    std::cout << "catbox_tests: пройдено " << g_passed << ", провалено " << g_failed << "\n";
    return g_failed == 0 ? 0 : 1;
}
