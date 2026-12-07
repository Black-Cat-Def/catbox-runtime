#include "capabilities.hpp"
#include "cgroup.hpp"
#include "cli.hpp"
#include "isolation.hpp"
#include "oci.hpp"
#include "seccomp.hpp"
#include "sync.hpp"
#include "telemetry.hpp"

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <nlohmann/json.hpp>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <vector>

#ifndef PR_GET_NO_NEW_PRIVS
#define PR_GET_NO_NEW_PRIVS 39
#endif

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
    CATBOX_EXPECT(!catbox::is_valid_hostname("a.-b"));
    CATBOX_EXPECT(!catbox::is_valid_hostname("a-.b"));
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

void test_user_spec_parsing() {
    {
        const std::optional<catbox::UserSpec> u = catbox::parse_user_spec("0");
        CATBOX_EXPECT(u.has_value() && u->uid == 0U && u->gid == 0U);
    }
    {
        const std::optional<catbox::UserSpec> u = catbox::parse_user_spec("1000");
        CATBOX_EXPECT(u.has_value() && u->uid == 1000U && u->gid == 1000U);
    }
    {
        const std::optional<catbox::UserSpec> u = catbox::parse_user_spec("1000:2000");
        CATBOX_EXPECT(u.has_value() && u->uid == 1000U && u->gid == 2000U);
    }
    {
        const std::optional<catbox::UserSpec> u = catbox::parse_user_spec("4294967295:4294967294");
        CATBOX_EXPECT(u.has_value() && u->uid == 4294967295U && u->gid == 4294967294U);
    }

    CATBOX_EXPECT(!catbox::parse_user_spec("").has_value());
    CATBOX_EXPECT(!catbox::parse_user_spec(":1000").has_value());
    CATBOX_EXPECT(!catbox::parse_user_spec("1000:").has_value());
    CATBOX_EXPECT(!catbox::parse_user_spec("1000:2000:3000").has_value());
    CATBOX_EXPECT(!catbox::parse_user_spec("-1").has_value());
    CATBOX_EXPECT(!catbox::parse_user_spec("root").has_value());
    CATBOX_EXPECT(!catbox::parse_user_spec("4294967296").has_value());
    CATBOX_EXPECT(!catbox::parse_user_spec("1:4294967296").has_value());

    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--rootfs", "/tmp/r", "--user", "1000:2000", "/bin/id"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.config.has_value());
        if (res.config.has_value()) {
            CATBOX_EXPECT(res.config->uid == 1000U);
            CATBOX_EXPECT(res.config->gid == 2000U);
        }
    }
    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--rootfs", "/tmp/r", "-u", "1500", "/bin/id"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.config.has_value());
        if (res.config.has_value()) {
            CATBOX_EXPECT(res.config->uid == 1500U);
            CATBOX_EXPECT(res.config->gid == 1500U);
        }
    }
    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--rootfs", "/tmp/r", "--user=500:600", "/bin/id"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.config.has_value());
        if (res.config.has_value()) {
            CATBOX_EXPECT(res.config->uid == 500U);
            CATBOX_EXPECT(res.config->gid == 600U);
        }
    }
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
        {"catbox", "run", "--rootfs", "/tmp/r", "--user"},
        {"catbox", "run", "--rootfs", "/tmp/r", "-u"},
        {"catbox", "run", "--rootfs", "/tmp/r", "--user=", "/bin/sh"},
        {"catbox", "run", "--rootfs", "/tmp/r", "--user", "bad:user", "/bin/sh"},
        {"catbox", "run", "--rootfs", "/tmp/r", "--", ""},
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

        std::filesystem::create_symlink(tmp_root / "outside_target", procs_file, ec);
        bool threw_symlink = false;
        try {
            cg.attach_process(4242);
        } catch (const std::runtime_error&) {
            threw_symlink = true;
        }
        CATBOX_EXPECT(threw_symlink);
        CATBOX_EXPECT(!std::filesystem::exists(tmp_root / "outside_target"));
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
            const std::filesystem::path mem_swap_max = cg.path() / "memory.swap.max";
            {
                std::ofstream out(mem_max);
            }
            {
                std::ofstream out(mem_swap_max);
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
            {
                std::ifstream swap_in(mem_swap_max);
                const std::string swap_text(
                    (std::istreambuf_iterator<char>(swap_in)),
                    std::istreambuf_iterator<char>()
                );
                CATBOX_EXPECT(swap_text == "0\n");
            }

            const long raw_ps = ::sysconf(_SC_PAGESIZE);
            const std::uint64_t page_size = raw_ps > 0
                ? static_cast<std::uint64_t>(raw_ps)
                : std::uint64_t{4096};

            {
                std::ofstream out(mem_max, std::ios::trunc);
            }
            std::error_code swap_ec;
            std::filesystem::remove(mem_swap_max, swap_ec);
            cg.set_memory_limit(page_size + std::uint64_t{100});
            {
                std::ifstream mem_in(mem_max);
                const std::string mem_text(
                    (std::istreambuf_iterator<char>(mem_in)),
                    std::istreambuf_iterator<char>()
                );
                CATBOX_EXPECT(mem_text == (std::to_string(page_size) + "\n"));
            }
            CATBOX_EXPECT(!std::filesystem::exists(mem_swap_max));

            bool threw_small = false;
            try {
                cg.set_memory_limit(page_size - std::uint64_t{1});
            } catch (const std::runtime_error&) {
                threw_small = true;
            }
            CATBOX_EXPECT(threw_small);

            std::error_code ec;
            std::filesystem::remove(mem_max, ec);
            std::filesystem::remove(mem_swap_max, ec);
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

    {
        const std::filesystem::path tmp_root =
            std::filesystem::temp_directory_path() /
            ("catbox_cg_fifo_test_" + std::to_string(static_cast<long>(::getpid())));
        std::filesystem::create_directories(tmp_root / "catbox");
        TempDirGuard dir_guard(tmp_root);

        const std::filesystem::path ctrl_fifo = tmp_root / "catbox" / "cgroup.controllers";
        if (::mkfifo(ctrl_fifo.c_str(), 0600) == 0) {
            catbox::CgroupManager cg("fifo-box", false, tmp_root, false);
            CATBOX_EXPECT(cg.controllers().empty());
        }
        std::error_code ec;
        std::filesystem::remove(ctrl_fifo, ec);

        {
            std::ofstream out(ctrl_fifo, std::ios::binary);
            out << std::string(70U * 1024U, 'x');
        }
        {
            catbox::CgroupManager cg("huge-ctrl-box", false, tmp_root, false);
            CATBOX_EXPECT(cg.controllers().empty());
        }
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
        catbox::CgroupMetrics stale_metrics;
        stale_metrics.memory_current_bytes = std::uint64_t{4096};
        catbox::ContainerRunStats stale_stats;
        stale_stats.container_id = "stale";
        stale_stats.exit_code = 42;
        stale_stats.term_signal = 9;
        stale_stats.wall_time_usec = std::uint64_t{999};
        stale_stats.metrics = stale_metrics;
        bool threw = false;
        try {
            (void)catbox::spawn_container_process(cfg, &stale_metrics, &stale_stats);
        } catch (const std::runtime_error&) {
            threw = true;
        }
        CATBOX_EXPECT(threw);
        CATBOX_EXPECT(!stale_metrics.has_any());
        CATBOX_EXPECT(stale_stats.container_id.empty());
        CATBOX_EXPECT(stale_stats.exit_code == 0);
        CATBOX_EXPECT(!stale_stats.term_signal.has_value());
        CATBOX_EXPECT(stale_stats.wall_time_usec == std::uint64_t{0});
        CATBOX_EXPECT(!stale_stats.metrics.has_any());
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

    {
        const std::filesystem::path fake_dir =
            std::filesystem::temp_directory_path() /
            ("catbox_test_spawn_val_" + std::to_string(static_cast<long>(::getpid())));
        std::error_code ec;
        std::filesystem::remove_all(fake_dir, ec);
        std::filesystem::create_directories(fake_dir);
        TempDirGuard dir_guard(fake_dir);

        auto expect_spawn_throws = [](const catbox::ContainerConfig& cfg) {
            try {
                (void)catbox::spawn_container_process(cfg);
                return false;
            } catch (const std::runtime_error&) {
                return true;
            }
        };

        catbox::ContainerConfig empty_cmd;
        empty_cmd.rootfs_path = fake_dir.string();
        CATBOX_EXPECT(expect_spawn_throws(empty_cmd));

        catbox::ContainerConfig empty_argv0 = empty_cmd;
        empty_argv0.command = {""};
        CATBOX_EXPECT(expect_spawn_throws(empty_argv0));

        catbox::ContainerConfig nul_cmd = empty_cmd;
        nul_cmd.command = {std::string("/bin/sh\0x", 9)};
        CATBOX_EXPECT(expect_spawn_throws(nul_cmd));

        catbox::ContainerConfig bad_host = empty_cmd;
        bad_host.command = {"/bin/true"};
        bad_host.hostname = "-bad-host";
        CATBOX_EXPECT(expect_spawn_throws(bad_host));

        catbox::ContainerConfig bad_cwd = empty_cmd;
        bad_cwd.command = {"/bin/true"};
        bad_cwd.working_dir = "relative/dir";
        CATBOX_EXPECT(expect_spawn_throws(bad_cwd));

        catbox::ContainerConfig trav_cwd = empty_cmd;
        trav_cwd.command = {"/bin/true"};
        trav_cwd.working_dir = "/tmp/../etc";
        CATBOX_EXPECT(expect_spawn_throws(trav_cwd));
    }
}

void test_no_new_privileges_syscall() {
    const pid_t pid = ::fork();
    CATBOX_EXPECT(pid >= 0);
    if (pid == 0) {
        bool ok = false;
        try {
            catbox::apply_no_new_privileges(false);
            ok = (::prctl(PR_GET_NO_NEW_PRIVS, 0UL, 0UL, 0UL, 0UL) == 1);
        } catch (...) {
            ok = false;
        }
        ::_exit(ok ? 0 : 1);
    }

    if (pid > 0) {
        int status = 0;
        pid_t waited = -1;
        do {
            waited = ::waitpid(pid, &status, 0);
        } while (waited < 0 && errno == EINTR);
        CATBOX_EXPECT(waited == pid);
        CATBOX_EXPECT(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
}

void test_default_dev_nodes() {
    const std::vector<catbox::DeviceNodeSpec> nodes = catbox::default_dev_nodes();
    CATBOX_EXPECT(nodes.size() == 6U);
    if (nodes.size() == 6U) {
        struct ExpectedNode {
            std::string_view name;
            unsigned int major;
            unsigned int minor;
        };
        const ExpectedNode expected[] = {
            {"null", 1U, 3U},
            {"zero", 1U, 5U},
            {"full", 1U, 7U},
            {"random", 1U, 8U},
            {"urandom", 1U, 9U},
            {"tty", 5U, 0U},
        };
        for (std::size_t i = 0; i < 6U; ++i) {
            CATBOX_EXPECT(nodes[i].name == expected[i].name);
            CATBOX_EXPECT(nodes[i].major == expected[i].major);
            CATBOX_EXPECT(nodes[i].minor == expected[i].minor);
            CATBOX_EXPECT(nodes[i].mode == 0666U);
        }
    }
}

bool expect_parse_oci_throws(std::string_view json_text) {
    try {
        (void)catbox::parse_oci_spec(json_text);
        return false;
    } catch (const std::runtime_error&) {
        return true;
    }
}

void test_oci_default_spec_and_serialization() {
    const catbox::OciSpec spec = catbox::default_oci_spec();
    CATBOX_EXPECT(spec.oci_version == "1.0.2");
    CATBOX_EXPECT(spec.hostname == "catbox");
    CATBOX_EXPECT(spec.root.path == "rootfs");
    CATBOX_EXPECT(!spec.root.readonly);
    CATBOX_EXPECT(!spec.process.terminal);
    CATBOX_EXPECT(spec.process.user.uid == 0U);
    CATBOX_EXPECT(spec.process.user.gid == 0U);
    CATBOX_EXPECT(spec.process.args == std::vector<std::string>{"/bin/sh"});
    CATBOX_EXPECT(spec.process.cwd == "/");
    CATBOX_EXPECT(spec.process.no_new_privileges);
    CATBOX_EXPECT(spec.process.capabilities.has_value());
    if (spec.process.capabilities.has_value()) {
        const std::vector<std::string> expected_caps = {
            "CAP_AUDIT_WRITE",
            "CAP_KILL",
            "CAP_NET_BIND_SERVICE"
        };
        CATBOX_EXPECT(spec.process.capabilities->bounding == expected_caps);
        CATBOX_EXPECT(spec.process.capabilities->effective == expected_caps);
        CATBOX_EXPECT(spec.process.capabilities->permitted == expected_caps);
        CATBOX_EXPECT(spec.process.capabilities->inheritable.empty());
        CATBOX_EXPECT(spec.process.capabilities->ambient.empty());
    }
    CATBOX_EXPECT(spec.process.rlimits.size() == 1U);
    if (spec.process.rlimits.size() == 1U) {
        CATBOX_EXPECT(spec.process.rlimits[0].type == "RLIMIT_NOFILE");
        CATBOX_EXPECT(spec.process.rlimits[0].soft == std::uint64_t{1024});
        CATBOX_EXPECT(spec.process.rlimits[0].hard == std::uint64_t{1024});
    }
    CATBOX_EXPECT(spec.mounts.size() == 3U);
    if (spec.mounts.size() == 3U) {
        CATBOX_EXPECT(spec.mounts[0].destination == "/proc");
        CATBOX_EXPECT(spec.mounts[0].type == "proc");
        CATBOX_EXPECT(spec.mounts[1].destination == "/dev");
        CATBOX_EXPECT(spec.mounts[1].type == "tmpfs");
        CATBOX_EXPECT(spec.mounts[2].destination == "/dev/shm");
        CATBOX_EXPECT(spec.mounts[2].type == "tmpfs");
    }
    CATBOX_EXPECT(spec.linux_config.namespaces.size() == 5U);
    if (spec.linux_config.namespaces.size() == 5U) {
        CATBOX_EXPECT(spec.linux_config.namespaces[0].type == "pid");
        CATBOX_EXPECT(spec.linux_config.namespaces[1].type == "network");
        CATBOX_EXPECT(spec.linux_config.namespaces[2].type == "ipc");
        CATBOX_EXPECT(spec.linux_config.namespaces[3].type == "uts");
        CATBOX_EXPECT(spec.linux_config.namespaces[4].type == "mount");
    }
    CATBOX_EXPECT(spec.linux_config.masked_paths == catbox::default_masked_paths());
    CATBOX_EXPECT(spec.linux_config.readonly_paths == catbox::default_readonly_paths());
    CATBOX_EXPECT(spec.linux_config.seccomp.has_value());

    const std::string formatted = catbox::serialize_oci_spec(spec);
    const nlohmann::json parsed_json = nlohmann::json::parse(formatted);
    CATBOX_EXPECT(parsed_json.at("ociVersion") == "1.0.2");
    CATBOX_EXPECT(parsed_json.at("hostname") == "catbox");
    CATBOX_EXPECT(parsed_json.at("root").at("path") == "rootfs");
    CATBOX_EXPECT(parsed_json.at("process").at("args") == nlohmann::json::array({"/bin/sh"}));
    CATBOX_EXPECT(parsed_json.at("process").at("noNewPrivileges") == true);
    CATBOX_EXPECT(parsed_json.at("process").at("rlimits").size() == 1U);
    CATBOX_EXPECT(parsed_json.at("linux").at("namespaces").size() == 5U);
    CATBOX_EXPECT(parsed_json.at("linux").at("maskedPaths").size() == 11U);
    CATBOX_EXPECT(parsed_json.at("linux").at("readonlyPaths").size() == 5U);
    CATBOX_EXPECT(parsed_json.at("linux").contains("seccomp"));
    CATBOX_EXPECT(!parsed_json.at("linux").contains("resources"));

    const catbox::OciSpec round_trip = catbox::parse_oci_spec(formatted);
    CATBOX_EXPECT(round_trip.oci_version == spec.oci_version);
    CATBOX_EXPECT(round_trip.hostname == spec.hostname);
    CATBOX_EXPECT(round_trip.root.path == spec.root.path);
    CATBOX_EXPECT(round_trip.root.readonly == spec.root.readonly);
    CATBOX_EXPECT(round_trip.process.terminal == spec.process.terminal);
    CATBOX_EXPECT(round_trip.process.user.uid == spec.process.user.uid);
    CATBOX_EXPECT(round_trip.process.user.gid == spec.process.user.gid);
    CATBOX_EXPECT(round_trip.process.args == spec.process.args);
    CATBOX_EXPECT(round_trip.process.env == spec.process.env);
    CATBOX_EXPECT(round_trip.process.cwd == spec.process.cwd);
    CATBOX_EXPECT(round_trip.process.no_new_privileges == spec.process.no_new_privileges);
    CATBOX_EXPECT(round_trip.process.capabilities.has_value() == spec.process.capabilities.has_value());
    CATBOX_EXPECT(round_trip.process.rlimits.size() == spec.process.rlimits.size());
    CATBOX_EXPECT(round_trip.mounts.size() == spec.mounts.size());
    CATBOX_EXPECT(round_trip.linux_config.namespaces.size() == spec.linux_config.namespaces.size());
    CATBOX_EXPECT(round_trip.linux_config.masked_paths == spec.linux_config.masked_paths);
    CATBOX_EXPECT(round_trip.linux_config.readonly_paths == spec.linux_config.readonly_paths);
    CATBOX_EXPECT(round_trip.linux_config.seccomp.has_value() == spec.linux_config.seccomp.has_value());

    const std::string compact = catbox::serialize_oci_spec(spec, -1);
    CATBOX_EXPECT(compact.find('\n') == std::string::npos);
    const catbox::OciSpec compact_parsed = catbox::parse_oci_spec(compact);
    CATBOX_EXPECT(compact_parsed.oci_version == spec.oci_version);
    CATBOX_EXPECT(compact_parsed.process.args == spec.process.args);
}

void test_oci_spec_parsing_custom() {
    const std::string custom_json = R"({
        "ociVersion": "1.1.0",
        "hostname": "web-01",
        "root": {
            "path": "/srv/rootfs",
            "readonly": true
        },
        "process": {
            "terminal": true,
            "user": { "uid": 1000, "gid": 2000 },
            "args": ["/bin/echo", ""],
            "env": ["PATH=/bin", "APP_ENV=prod"],
            "cwd": "/app",
            "noNewPrivileges": false,
            "capabilities": {
                "bounding": ["CAP_NET_BIND_SERVICE"],
                "effective": ["CAP_NET_BIND_SERVICE"],
                "inheritable": [],
                "permitted": ["CAP_NET_BIND_SERVICE"],
                "ambient": []
            }
        },
        "mounts": [
            {
                "destination": "/proc",
                "type": "proc",
                "source": "proc",
                "options": ["nosuid", "noexec"]
            }
        ],
        "linux": {
            "cgroupsPath": "/catbox/web-01",
            "namespaces": [
                { "type": "pid", "path": "/proc/123/ns/pid" },
                { "type": "mount" }
            ],
            "resources": {
                "memory": { "limit": 67108864 },
                "cpu": { "quota": 50000, "period": 100000 },
                "pids": { "limit": 64 }
            }
        }
    })";

    const catbox::OciSpec parsed = catbox::parse_oci_spec(custom_json);
    CATBOX_EXPECT(parsed.oci_version == "1.1.0");
    CATBOX_EXPECT(parsed.hostname == "web-01");
    CATBOX_EXPECT(parsed.root.path == "/srv/rootfs");
    CATBOX_EXPECT(parsed.root.readonly);
    CATBOX_EXPECT(parsed.process.terminal);
    CATBOX_EXPECT(parsed.process.user.uid == 1000U);
    CATBOX_EXPECT(parsed.process.user.gid == 2000U);
    CATBOX_EXPECT(parsed.process.args.size() == 2U);
    CATBOX_EXPECT(parsed.process.args[0] == "/bin/echo");
    CATBOX_EXPECT(parsed.process.args[1].empty());
    CATBOX_EXPECT(parsed.process.env == (std::vector<std::string>{"PATH=/bin", "APP_ENV=prod"}));
    CATBOX_EXPECT(parsed.process.cwd == "/app");
    CATBOX_EXPECT(!parsed.process.no_new_privileges);
    CATBOX_EXPECT(parsed.process.capabilities.has_value());
    if (parsed.process.capabilities.has_value()) {
        CATBOX_EXPECT(parsed.process.capabilities->bounding == std::vector<std::string>{"CAP_NET_BIND_SERVICE"});
    }
    CATBOX_EXPECT(parsed.mounts.size() == 1U);
    CATBOX_EXPECT(parsed.linux_config.cgroups_path == "/catbox/web-01");
    CATBOX_EXPECT(parsed.linux_config.namespaces.size() == 2U);
    if (parsed.linux_config.namespaces.size() == 2U) {
        CATBOX_EXPECT(parsed.linux_config.namespaces[0].path == "/proc/123/ns/pid");
        CATBOX_EXPECT(parsed.linux_config.namespaces[1].path.empty());
    }
    CATBOX_EXPECT(parsed.linux_config.resources.has_value());
    if (parsed.linux_config.resources.has_value()) {
        const auto& res = *parsed.linux_config.resources;
        CATBOX_EXPECT(res.memory.has_value() && res.memory->limit == std::uint64_t{67108864});
        CATBOX_EXPECT(res.cpu.has_value() && res.cpu->quota == std::uint64_t{50000});
        CATBOX_EXPECT(res.cpu.has_value() && res.cpu->period == std::uint64_t{100000});
        CATBOX_EXPECT(res.pids.has_value() && res.pids->limit == std::uint64_t{64});
    }

    const catbox::OciSpec rt = catbox::parse_oci_spec(catbox::serialize_oci_spec(parsed));
    CATBOX_EXPECT(rt.linux_config.cgroups_path == "/catbox/web-01");
    CATBOX_EXPECT(rt.linux_config.resources.has_value());
    if (rt.linux_config.resources.has_value()) {
        CATBOX_EXPECT(rt.linux_config.resources->memory->limit == std::uint64_t{67108864});
        CATBOX_EXPECT(rt.linux_config.resources->cpu->quota == std::uint64_t{50000});
        CATBOX_EXPECT(rt.linux_config.resources->cpu->period == std::uint64_t{100000});
        CATBOX_EXPECT(rt.linux_config.resources->pids->limit == std::uint64_t{64});
    }

    const std::string unlimited_json = R"({
        "ociVersion": "1.0.2",
        "root": { "path": "rootfs" },
        "process": {
            "args": ["/bin/sh"],
            "capabilities": null
        },
        "linux": {
            "resources": {
                "memory": { "limit": -1 },
                "cpu": { "quota": -1, "period": 100000 },
                "pids": { "limit": -1 }
            }
        }
    })";
    const catbox::OciSpec unlimited = catbox::parse_oci_spec(unlimited_json);
    CATBOX_EXPECT(!unlimited.process.no_new_privileges);
    CATBOX_EXPECT(!unlimited.process.capabilities.has_value());
    CATBOX_EXPECT(unlimited.linux_config.resources.has_value());
    if (unlimited.linux_config.resources.has_value()) {
        const auto& res = *unlimited.linux_config.resources;
        CATBOX_EXPECT(res.memory.has_value() && !res.memory->limit.has_value());
        CATBOX_EXPECT(res.cpu.has_value() && !res.cpu->quota.has_value());
        CATBOX_EXPECT(res.cpu.has_value() && res.cpu->period == std::uint64_t{100000});
        CATBOX_EXPECT(res.pids.has_value() && !res.pids->limit.has_value());
    }

    const std::string null_res_json = R"({
        "ociVersion": "1.0.2",
        "root": { "path": "rootfs" },
        "process": {
            "args": ["/bin/sh"],
            "env": null,
            "rlimits": null,
            "capabilities": {
                "bounding": null,
                "effective": ["CAP_KILL"],
                "permitted": ["CAP_KILL"]
            }
        },
        "mounts": null,
        "linux": {
            "namespaces": null,
            "resources": null,
            "maskedPaths": null,
            "readonlyPaths": null,
            "seccomp": null
        }
    })";
    const catbox::OciSpec null_res = catbox::parse_oci_spec(null_res_json);
    CATBOX_EXPECT(!null_res.linux_config.resources.has_value());
    CATBOX_EXPECT(null_res.process.env.empty());
    CATBOX_EXPECT(null_res.process.rlimits.empty());
    CATBOX_EXPECT(null_res.process.capabilities.has_value());
    if (null_res.process.capabilities.has_value()) {
        CATBOX_EXPECT(null_res.process.capabilities->bounding.empty());
        CATBOX_EXPECT(null_res.process.capabilities->effective == std::vector<std::string>{"CAP_KILL"});
    }
    CATBOX_EXPECT(null_res.mounts.empty());
    CATBOX_EXPECT(null_res.linux_config.namespaces.empty());
    CATBOX_EXPECT(null_res.linux_config.masked_paths.empty());
    CATBOX_EXPECT(null_res.linux_config.readonly_paths.empty());
    CATBOX_EXPECT(!null_res.linux_config.seccomp.has_value());

    const std::string null_mount_opts_json = R"({
        "ociVersion": "1.0.2",
        "hostname": null,
        "root": { "path": "rootfs", "readonly": null },
        "process": {
            "terminal": null,
            "cwd": null,
            "noNewPrivileges": null,
            "user": { "uid": null, "gid": null },
            "args": ["/bin/sh"]
        },
        "mounts": [{ "destination": "/proc", "type": "proc", "source": "proc", "options": null }],
        "linux": { "cgroupsPath": null }
    })";
    const catbox::OciSpec null_mount_opts = catbox::parse_oci_spec(null_mount_opts_json);
    CATBOX_EXPECT(null_mount_opts.hostname == "catbox");
    CATBOX_EXPECT(!null_mount_opts.root.readonly);
    CATBOX_EXPECT(null_mount_opts.process.cwd == "/");
    CATBOX_EXPECT(null_mount_opts.process.user.uid == 0U);
    CATBOX_EXPECT(null_mount_opts.process.user.gid == 0U);
    CATBOX_EXPECT(null_mount_opts.mounts.size() == 1U);
    if (null_mount_opts.mounts.size() == 1U) {
        CATBOX_EXPECT(null_mount_opts.mounts[0].options.empty());
    }
}

void test_oci_spec_parsing_errors() {
    CATBOX_EXPECT(expect_parse_oci_throws("{bad"));
    CATBOX_EXPECT(expect_parse_oci_throws("[]"));

    CATBOX_EXPECT(expect_parse_oci_throws(R"({"root":{"path":"rootfs"},"process":{"args":["/bin/sh"]}})"));
    CATBOX_EXPECT(expect_parse_oci_throws(R"({"ociVersion":"","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]}})"));
    CATBOX_EXPECT(expect_parse_oci_throws(R"({"ociVersion":"2.0.0","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]}})"));
    CATBOX_EXPECT(expect_parse_oci_throws(R"({"ociVersion":"0.9.0","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]}})"));
    CATBOX_EXPECT(expect_parse_oci_throws(R"({"ociVersion":"1.x.0","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]}})"));

    CATBOX_EXPECT(expect_parse_oci_throws(R"({"ociVersion":"1.0.2","process":{"args":["/bin/sh"]}})"));
    CATBOX_EXPECT(expect_parse_oci_throws(R"({"ociVersion":"1.0.2","root":{"path":""},"process":{"args":["/bin/sh"]}})"));

    CATBOX_EXPECT(expect_parse_oci_throws(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"}})"));
    CATBOX_EXPECT(expect_parse_oci_throws(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":[]}})"));
    CATBOX_EXPECT(expect_parse_oci_throws(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":[""]}})"));
    CATBOX_EXPECT(expect_parse_oci_throws(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"],"cwd":"app"}})"));
    CATBOX_EXPECT(expect_parse_oci_throws(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"],"env":["NOEQUALS"]}})"));
    CATBOX_EXPECT(expect_parse_oci_throws(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"],"env":["=val"]}})"));
    CATBOX_EXPECT(expect_parse_oci_throws(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"],"user":{"uid":-1}}})"));
    CATBOX_EXPECT(expect_parse_oci_throws(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"],"capabilities":{"bounding":["SYS_ADMIN"]}}})"));

    CATBOX_EXPECT(expect_parse_oci_throws(R"({"ociVersion":"1.0.2","hostname":"-bad","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]}})"));
    CATBOX_EXPECT(expect_parse_oci_throws(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"mounts":[{"destination":"proc","type":"proc","source":"proc"}]})"));
    CATBOX_EXPECT(expect_parse_oci_throws(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"namespaces":[{"type":"unknown_ns"}]}})"));

    CATBOX_EXPECT(expect_parse_oci_throws(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"resources":{"memory":{"limit":0}}}})"));
    CATBOX_EXPECT(expect_parse_oci_throws(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"resources":{"memory":{"limit":1024}}}})"));
    CATBOX_EXPECT(expect_parse_oci_throws(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"resources":{"memory":{"limit":-2}}}})"));
    CATBOX_EXPECT(expect_parse_oci_throws(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"resources":{"memory":{"limit":"64M"}}}})"));

    CATBOX_EXPECT(expect_parse_oci_throws(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"resources":{"cpu":{"quota":0}}}})"));
    CATBOX_EXPECT(expect_parse_oci_throws(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"resources":{"cpu":{"quota":500}}}})"));
    CATBOX_EXPECT(expect_parse_oci_throws(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"resources":{"cpu":{"quota":-2}}}})"));
    CATBOX_EXPECT(expect_parse_oci_throws(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"resources":{"cpu":{"quota":50.5}}}})"));
    CATBOX_EXPECT(expect_parse_oci_throws(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"resources":{"cpu":{"period":999}}}})"));
    CATBOX_EXPECT(expect_parse_oci_throws(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"resources":{"cpu":{"period":1000001}}}})"));

    CATBOX_EXPECT(expect_parse_oci_throws(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"resources":{"pids":{"limit":0}}}})"));
    CATBOX_EXPECT(expect_parse_oci_throws(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"resources":{"pids":{"limit":-2}}}})"));
    CATBOX_EXPECT(expect_parse_oci_throws(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"resources":{"pids":{"limit":4194305}}}})"));

    CATBOX_EXPECT(expect_parse_oci_throws(R"({"ociVersion":"1.0.2","hostname":"a\u0000b","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]}})"));
    CATBOX_EXPECT(expect_parse_oci_throws(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh","x\u0000y"]}})"));
    CATBOX_EXPECT(expect_parse_oci_throws(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"mounts":[{"destination":"/proc\u0000bad","type":"proc","source":"proc"}]})"));
    CATBOX_EXPECT(expect_parse_oci_throws(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"cgroupsPath":"/catbox/id\u0000bad"}})"));
}

void test_oci_spec_file_io() {
    const std::filesystem::path tmp_dir =
        std::filesystem::temp_directory_path() /
        ("catbox_oci_test_" + std::to_string(static_cast<long>(::getpid())));
    std::error_code ec;
    std::filesystem::remove_all(tmp_dir, ec);
    std::filesystem::create_directories(tmp_dir);
    TempDirGuard dir_guard(tmp_dir);

    const std::filesystem::path config_path = tmp_dir / "config.json";
    const catbox::OciSpec initial = catbox::default_oci_spec();
    catbox::save_oci_spec_file(config_path, initial, false);
    CATBOX_EXPECT(std::filesystem::is_regular_file(config_path));

    const catbox::OciSpec loaded = catbox::load_oci_spec_file(config_path);
    CATBOX_EXPECT(loaded.oci_version == initial.oci_version);
    CATBOX_EXPECT(loaded.hostname == initial.hostname);
    CATBOX_EXPECT(loaded.root.path == initial.root.path);
    CATBOX_EXPECT(loaded.process.args == initial.process.args);

    bool threw_exists = false;
    try {
        catbox::save_oci_spec_file(config_path, initial, false);
    } catch (const std::runtime_error&) {
        threw_exists = true;
    }
    CATBOX_EXPECT(threw_exists);

    catbox::OciSpec updated = initial;
    updated.hostname = "reloaded-box";
    catbox::save_oci_spec_file(config_path, updated, true);
    const catbox::OciSpec reloaded = catbox::load_oci_spec_file(config_path);
    CATBOX_EXPECT(reloaded.hostname == "reloaded-box");

    bool threw_missing = false;
    try {
        (void)catbox::load_oci_spec_file(tmp_dir / "missing.json");
    } catch (const std::runtime_error&) {
        threw_missing = true;
    }
    CATBOX_EXPECT(threw_missing);

    bool threw_dir = false;
    try {
        (void)catbox::load_oci_spec_file(tmp_dir);
    } catch (const std::runtime_error&) {
        threw_dir = true;
    }
    CATBOX_EXPECT(threw_dir);

    bool threw_missing_parent = false;
    try {
        catbox::save_oci_spec_file(tmp_dir / "nonexistent" / "config.json", initial, false);
    } catch (const std::runtime_error&) {
        threw_missing_parent = true;
    }
    CATBOX_EXPECT(threw_missing_parent);

    bool threw_file_parent = false;
    try {
        catbox::save_oci_spec_file(config_path / "nested.json", initial, false);
    } catch (const std::runtime_error&) {
        threw_file_parent = true;
    }
    CATBOX_EXPECT(threw_file_parent);

    const std::filesystem::path huge_spec = tmp_dir / "huge_config.json";
    {
        std::ofstream out(huge_spec, std::ios::binary);
        const std::string chunk(65536U, ' ');
        for (std::size_t i = 0; i < 65U; ++i) {
            out.write(chunk.data(), static_cast<std::streamsize>(chunk.size()));
        }
    }
    bool threw_huge_oci = false;
    try {
        (void)catbox::load_oci_spec_file(huge_spec);
    } catch (const std::runtime_error&) {
        threw_huge_oci = true;
    }
    std::filesystem::remove(huge_spec, ec);
    CATBOX_EXPECT(threw_huge_oci);
}

void test_spec_cli_parsing_valid() {
    {
        const std::vector<std::string_view> args{"catbox", "spec"};
        const catbox::SpecParseResult res = catbox::parse_spec_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.options.has_value());
        if (res.options.has_value()) {
            CATBOX_EXPECT(res.options->output_path == std::filesystem::path("config.json"));
            CATBOX_EXPECT(res.options->rootfs_path == "rootfs");
            CATBOX_EXPECT(res.options->hostname == "catbox");
            CATBOX_EXPECT(!res.options->force);
        }
    }

    {
        const std::vector<std::string_view> args{
            "catbox", "spec", "--bundle", "/tmp/b1", "--rootfs", "/srv/root",
            "--hostname", "app-01", "--force"
        };
        const catbox::SpecParseResult res = catbox::parse_spec_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.options.has_value());
        if (res.options.has_value()) {
            CATBOX_EXPECT(res.options->output_path == (std::filesystem::path("/tmp/b1") / "config.json"));
            CATBOX_EXPECT(res.options->rootfs_path == "/srv/root");
            CATBOX_EXPECT(res.options->hostname == "app-01");
            CATBOX_EXPECT(res.options->force);
        }
    }

    {
        const std::vector<std::string_view> args{"catbox", "spec", "-b", "/tmp/b2", "-f"};
        const catbox::SpecParseResult res = catbox::parse_spec_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.options.has_value());
        if (res.options.has_value()) {
            CATBOX_EXPECT(res.options->output_path == (std::filesystem::path("/tmp/b2") / "config.json"));
            CATBOX_EXPECT(res.options->force);
        }
    }

    {
        const std::vector<std::string_view> args{
            "catbox", "spec", "--bundle=/tmp/b3", "--rootfs=/r3", "--hostname=box3"
        };
        const catbox::SpecParseResult res = catbox::parse_spec_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.options.has_value());
        if (res.options.has_value()) {
            CATBOX_EXPECT(res.options->output_path == (std::filesystem::path("/tmp/b3") / "config.json"));
            CATBOX_EXPECT(res.options->rootfs_path == "/r3");
            CATBOX_EXPECT(res.options->hostname == "box3");
            CATBOX_EXPECT(!res.options->force);
        }
    }

    {
        const std::vector<std::string_view> args{"catbox", "spec", "--output", "/tmp/custom.json"};
        const catbox::SpecParseResult res = catbox::parse_spec_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.options.has_value());
        if (res.options.has_value()) {
            CATBOX_EXPECT(res.options->output_path == std::filesystem::path("/tmp/custom.json"));
        }
    }

    {
        const std::vector<std::string_view> args{"catbox", "spec", "-o", "/tmp/custom2.json"};
        const catbox::SpecParseResult res = catbox::parse_spec_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.options.has_value());
        if (res.options.has_value()) {
            CATBOX_EXPECT(res.options->output_path == std::filesystem::path("/tmp/custom2.json"));
        }
    }

    {
        const std::vector<std::string_view> args{"catbox", "spec", "--output=/tmp/custom3.json"};
        const catbox::SpecParseResult res = catbox::parse_spec_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.options.has_value());
        if (res.options.has_value()) {
            CATBOX_EXPECT(res.options->output_path == std::filesystem::path("/tmp/custom3.json"));
        }
    }

    {
        const std::vector<std::string_view> args{"catbox", "spec", "--help"};
        const catbox::SpecParseResult res = catbox::parse_spec_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::HelpRequested);
        CATBOX_EXPECT(!res.options.has_value());
    }

    {
        const std::vector<std::string_view> args{"catbox", "spec", "--bundle", "/tmp/b", "-h"};
        const catbox::SpecParseResult res = catbox::parse_spec_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::HelpRequested);
        CATBOX_EXPECT(!res.options.has_value());
    }
}

void test_spec_cli_parsing_errors() {
    const std::vector<std::vector<std::string_view>> invalid_cases{
        {"catbox", "spec", "--bundle"},
        {"catbox", "spec", "-b"},
        {"catbox", "spec", "--output"},
        {"catbox", "spec", "-o"},
        {"catbox", "spec", "--rootfs"},
        {"catbox", "spec", "--hostname"},
        {"catbox", "spec", "--bundle="},
        {"catbox", "spec", "--bundle", ""},
        {"catbox", "spec", "--output="},
        {"catbox", "spec", "--output", ""},
        {"catbox", "spec", "--rootfs="},
        {"catbox", "spec", "--hostname="},
        {"catbox", "spec", "--hostname=-bad"},
        {"catbox", "spec", "--hostname=a..b"},
        {"catbox", "spec", "--bundle", "/tmp/b", "--output", "/tmp/c.json"},
        {"catbox", "spec", "-b", "/tmp/b", "-o", "/tmp/c.json"},
        {"catbox", "spec", "--unknown"},
        {"catbox", "spec", "-x"},
        {"catbox", "spec", "--"},
        {"catbox", "spec", "extra"},
    };

    for (const auto& args : invalid_cases) {
        CerrCapture capture;
        const catbox::SpecParseResult res = catbox::parse_spec_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Error);
        CATBOX_EXPECT(!res.options.has_value());
        CATBOX_EXPECT(!capture.str().empty());
    }
}

void test_oci_bundle_to_container_config() {
    const std::filesystem::path bundle_dir =
        std::filesystem::temp_directory_path() / "catbox_unit_bundle_dir";

    {
        const catbox::OciSpec spec = catbox::default_oci_spec();
        const catbox::ContainerConfig cfg = catbox::container_config_from_oci_spec(spec, bundle_dir);
        CATBOX_EXPECT(std::filesystem::path(cfg.rootfs_path) == (bundle_dir / "rootfs").lexically_normal());
        CATBOX_EXPECT(cfg.hostname == "catbox");
        CATBOX_EXPECT(cfg.command == std::vector<std::string>{"/bin/sh"});
        CATBOX_EXPECT(cfg.env == spec.process.env);
        CATBOX_EXPECT(cfg.working_dir == "/");
        CATBOX_EXPECT(!cfg.readonly_rootfs);
        CATBOX_EXPECT(cfg.no_new_privileges);
        CATBOX_EXPECT(cfg.container_id.empty());
        CATBOX_EXPECT(!cfg.memory_limit_bytes.has_value());
        CATBOX_EXPECT(!cfg.cpu_limit.has_value());
        CATBOX_EXPECT(!cfg.pids_limit.has_value());
        CATBOX_EXPECT(cfg.network_mode == catbox::NetworkMode::None);
        CATBOX_EXPECT(cfg.mount_dev_shm);
        CATBOX_EXPECT(cfg.shm_size_bytes == std::uint64_t{65536} * 1024U);
        CATBOX_EXPECT(cfg.rlimits.size() == 1U);
        CATBOX_EXPECT(cfg.masked_paths.size() == 11U);
        CATBOX_EXPECT(cfg.readonly_paths.size() == 5U);
        CATBOX_EXPECT(cfg.seccomp.has_value());
    }

    {
        const std::filesystem::path abs_rootfs =
            (std::filesystem::temp_directory_path() / "catbox_abs_rootfs").lexically_normal();
        catbox::OciSpec spec = catbox::default_oci_spec();
        spec.root.path = abs_rootfs.string();
        spec.root.readonly = true;
        spec.hostname = "oci-node";
        spec.process.args = {"/bin/sh", "-c", "pwd"};
        spec.process.env = {"PATH=/bin", "FOO=bar"};
        spec.process.cwd = "/app";
        spec.process.user = {1000U, 2000U};
        spec.process.no_new_privileges = false;
        spec.linux_config.cgroups_path = "/catbox/web-01";
        catbox::OciLinuxResources res;
        res.memory = catbox::OciMemoryResources{std::uint64_t{67108864}};
        res.cpu = catbox::OciCpuResources{std::uint64_t{25000}, std::uint64_t{50000}};
        res.pids = catbox::OciPidsResources{std::uint64_t{48}};
        spec.linux_config.resources = res;

        const catbox::ContainerConfig cfg = catbox::container_config_from_oci_spec(spec, bundle_dir);
        CATBOX_EXPECT(cfg.rootfs_path == abs_rootfs.string());
        CATBOX_EXPECT(cfg.readonly_rootfs);
        CATBOX_EXPECT(!cfg.no_new_privileges);
        CATBOX_EXPECT(cfg.hostname == "oci-node");
        CATBOX_EXPECT(cfg.command == (std::vector<std::string>{"/bin/sh", "-c", "pwd"}));
        CATBOX_EXPECT(cfg.env == (std::vector<std::string>{"PATH=/bin", "FOO=bar"}));
        CATBOX_EXPECT(cfg.working_dir == "/app");
        CATBOX_EXPECT(cfg.uid == 1000U);
        CATBOX_EXPECT(cfg.gid == 2000U);
        CATBOX_EXPECT(cfg.container_id == "web-01");
        CATBOX_EXPECT(cfg.memory_limit_bytes == std::uint64_t{67108864});
        CATBOX_EXPECT(cfg.cpu_limit.has_value());
        if (cfg.cpu_limit.has_value()) {
            CATBOX_EXPECT(cfg.cpu_limit->quota_us == std::uint64_t{25000});
            CATBOX_EXPECT(cfg.cpu_limit->period_us == std::uint64_t{50000});
        }
        CATBOX_EXPECT(cfg.pids_limit == std::uint64_t{48});
    }

    {
        catbox::OciSpec spec = catbox::default_oci_spec();
        spec.linux_config.cgroups_path = "catbox/web-02";
        catbox::OciLinuxResources res;
        res.cpu = catbox::OciCpuResources{std::uint64_t{50000}, std::nullopt};
        spec.linux_config.resources = res;

        const catbox::ContainerConfig cfg = catbox::container_config_from_oci_spec(spec, bundle_dir);
        CATBOX_EXPECT(cfg.container_id == "web-02");
        CATBOX_EXPECT(cfg.cpu_limit.has_value());
        if (cfg.cpu_limit.has_value()) {
            CATBOX_EXPECT(cfg.cpu_limit->quota_us == std::uint64_t{50000});
            CATBOX_EXPECT(cfg.cpu_limit->period_us == std::uint64_t{100000});
        }

        spec.linux_config.cgroups_path = "web-03";
        const catbox::ContainerConfig cfg_direct = catbox::container_config_from_oci_spec(spec, bundle_dir);
        CATBOX_EXPECT(cfg_direct.container_id == "web-03");
    }

    {
        catbox::OciSpec bad_cg = catbox::default_oci_spec();
        bad_cg.linux_config.cgroups_path = "/system.slice/foo.scope";
        bool threw = false;
        try {
            (void)catbox::container_config_from_oci_spec(bad_cg, bundle_dir);
        } catch (const std::runtime_error&) {
            threw = true;
        }
        CATBOX_EXPECT(threw);
    }

    {
        catbox::OciSpec bad_ns = catbox::default_oci_spec();
        bad_ns.linux_config.namespaces.push_back({"cgroup", "/proc/1/ns/cgroup"});
        bool threw = false;
        try {
            (void)catbox::container_config_from_oci_spec(bad_ns, bundle_dir);
        } catch (const std::runtime_error&) {
            threw = true;
        }
        CATBOX_EXPECT(threw);
    }

    {
        catbox::OciSpec dup_ns = catbox::default_oci_spec();
        dup_ns.linux_config.namespaces.push_back({"pid", ""});
        bool threw = false;
        try {
            (void)catbox::container_config_from_oci_spec(dup_ns, bundle_dir);
        } catch (const std::runtime_error&) {
            threw = true;
        }
        CATBOX_EXPECT(threw);
    }

    for (const char* unsup_ns : {"user", "cgroup", "time"}) {
        catbox::OciSpec ns_spec = catbox::default_oci_spec();
        ns_spec.linux_config.namespaces.push_back({unsup_ns, ""});
        bool threw = false;
        try {
            (void)catbox::container_config_from_oci_spec(ns_spec, bundle_dir);
        } catch (const std::runtime_error&) {
            threw = true;
        }
        CATBOX_EXPECT(threw);
    }

    {
        catbox::OciSpec bad_mount = catbox::default_oci_spec();
        bad_mount.mounts.push_back({"/data", "bind", "/srv/data", {"ro"}});
        bool threw = false;
        try {
            (void)catbox::container_config_from_oci_spec(bad_mount, bundle_dir);
        } catch (const std::runtime_error&) {
            threw = true;
        }
        CATBOX_EXPECT(threw);
    }

    const std::filesystem::path tmp_root =
        std::filesystem::temp_directory_path() /
        ("catbox_bundle_io_" + std::to_string(static_cast<long>(::getpid())));
    std::error_code ec;
    std::filesystem::remove_all(tmp_root, ec);
    std::filesystem::create_directories(tmp_root);
    TempDirGuard dir_guard(tmp_root);

    bool threw_empty = false;
    try {
        (void)catbox::load_oci_bundle(std::filesystem::path{});
    } catch (const std::runtime_error&) {
        threw_empty = true;
    }
    CATBOX_EXPECT(threw_empty);

    bool threw_missing_dir = false;
    try {
        (void)catbox::load_oci_bundle(tmp_root / "missing");
    } catch (const std::runtime_error&) {
        threw_missing_dir = true;
    }
    CATBOX_EXPECT(threw_missing_dir);

    bool threw_no_config = false;
    try {
        (void)catbox::load_oci_bundle(tmp_root);
    } catch (const std::runtime_error&) {
        threw_no_config = true;
    }
    CATBOX_EXPECT(threw_no_config);

    const std::filesystem::path not_dir = tmp_root / "plain_file";
    {
        std::ofstream out(not_dir);
        out << "file\n";
    }
    bool threw_not_dir = false;
    try {
        (void)catbox::load_oci_bundle(not_dir);
    } catch (const std::runtime_error&) {
        threw_not_dir = true;
    }
    CATBOX_EXPECT(threw_not_dir);
}

void test_run_cli_bundle_parsing() {
    const std::filesystem::path bundle_dir =
        std::filesystem::temp_directory_path() /
        ("catbox_run_bundle_" + std::to_string(static_cast<long>(::getpid())));
    std::error_code ec;
    std::filesystem::remove_all(bundle_dir, ec);
    std::filesystem::create_directories(bundle_dir);
    TempDirGuard dir_guard(bundle_dir);

    catbox::OciSpec spec = catbox::default_oci_spec();
    spec.hostname = "bundle-box";
    spec.root.path = "rootfs";
    spec.root.readonly = true;
    spec.process.args = {"/bin/sh", "-c", "pwd"};
    spec.process.env = {"PATH=/bin", "APP=ok"};
    spec.process.cwd = "/tmp";
    spec.linux_config.cgroups_path = "/catbox/bundle-id";
    catbox::OciLinuxResources res;
    res.memory = catbox::OciMemoryResources{std::uint64_t{33554432}};
    res.cpu = catbox::OciCpuResources{std::uint64_t{25000}, std::uint64_t{100000}};
    res.pids = catbox::OciPidsResources{std::uint64_t{16}};
    spec.linux_config.resources = res;
    catbox::save_oci_spec_file(bundle_dir / "config.json", spec, true);

    const std::string bundle_str = bundle_dir.string();
    const std::string bundle_eq = "--bundle=" + bundle_str;

    {
        const std::vector<std::string_view> args{"catbox", "run", "--bundle", bundle_str};
        const catbox::ParseResult parsed = catbox::parse_run_args(args);
        CATBOX_EXPECT(parsed.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(parsed.config.has_value());
        if (parsed.config.has_value()) {
            CATBOX_EXPECT(std::filesystem::path(parsed.config->rootfs_path) == (bundle_dir / "rootfs").lexically_normal());
            CATBOX_EXPECT(parsed.config->hostname == "bundle-box");
            CATBOX_EXPECT(parsed.config->container_id == "bundle-id");
            CATBOX_EXPECT(parsed.config->readonly_rootfs);
            CATBOX_EXPECT(parsed.config->working_dir == "/tmp");
            CATBOX_EXPECT(parsed.config->env == (std::vector<std::string>{"PATH=/bin", "APP=ok"}));
            CATBOX_EXPECT(parsed.config->command == (std::vector<std::string>{"/bin/sh", "-c", "pwd"}));
            CATBOX_EXPECT(parsed.config->memory_limit_bytes == std::uint64_t{33554432});
            CATBOX_EXPECT(parsed.config->cpu_limit.has_value() && parsed.config->cpu_limit->quota_us == std::uint64_t{25000});
            CATBOX_EXPECT(parsed.config->pids_limit == std::uint64_t{16});
        }
    }

    {
        const std::vector<std::string_view> args{"catbox", "run", "-b", bundle_str};
        const catbox::ParseResult parsed = catbox::parse_run_args(args);
        CATBOX_EXPECT(parsed.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(parsed.config.has_value());
        if (parsed.config.has_value()) {
            CATBOX_EXPECT(parsed.config->hostname == "bundle-box");
        }
    }

    {
        const std::vector<std::string_view> args{"catbox", "run", bundle_eq};
        const catbox::ParseResult parsed = catbox::parse_run_args(args);
        CATBOX_EXPECT(parsed.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(parsed.config.has_value());
        if (parsed.config.has_value()) {
            CATBOX_EXPECT(parsed.config->container_id == "bundle-id");
        }
    }

    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--bundle", bundle_str, "--hostname", "override-box",
            "--id", "override-id", "--user", "1001:2002", "--memory", "64M", "--cpu", "0.5", "--pids", "64",
            "--verbose", "--new-session", "--", "/bin/echo", "hi"
        };
        const catbox::ParseResult parsed = catbox::parse_run_args(args);
        CATBOX_EXPECT(parsed.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(parsed.config.has_value());
        if (parsed.config.has_value()) {
            CATBOX_EXPECT(std::filesystem::path(parsed.config->rootfs_path) == (bundle_dir / "rootfs").lexically_normal());
            CATBOX_EXPECT(parsed.config->env == (std::vector<std::string>{"PATH=/bin", "APP=ok"}));
            CATBOX_EXPECT(parsed.config->working_dir == "/tmp");
            CATBOX_EXPECT(parsed.config->uid == 1001U);
            CATBOX_EXPECT(parsed.config->gid == 2002U);
            CATBOX_EXPECT(parsed.config->readonly_rootfs);
            CATBOX_EXPECT(parsed.config->hostname == "override-box");
            CATBOX_EXPECT(parsed.config->container_id == "override-id");
            CATBOX_EXPECT(parsed.config->memory_limit_bytes == std::uint64_t{64} * 1024U * 1024U);
            CATBOX_EXPECT(parsed.config->cpu_limit.has_value() && parsed.config->cpu_limit->quota_us == std::uint64_t{50000});
            CATBOX_EXPECT(parsed.config->pids_limit == std::uint64_t{64});
            CATBOX_EXPECT(parsed.config->verbose);
            CATBOX_EXPECT(parsed.config->new_session);
            CATBOX_EXPECT(parsed.config->command == (std::vector<std::string>{"/bin/echo", "hi"}));
        }
    }

    {
        const std::vector<std::string_view> args{"catbox", "run", "--bundle", "/nonexistent", "--help"};
        const catbox::ParseResult parsed = catbox::parse_run_args(args);
        CATBOX_EXPECT(parsed.status == catbox::ParseStatus::HelpRequested);
        CATBOX_EXPECT(!parsed.config.has_value());
    }

    const std::vector<std::vector<std::string_view>> invalid_cases{
        {"catbox", "run", "--bundle", bundle_str, "--rootfs", "/tmp/r"},
        {"catbox", "run", "-b", bundle_str, "--rootfs", "/tmp/r"},
        {"catbox", "run", "--bundle"},
        {"catbox", "run", "-b"},
        {"catbox", "run", "--bundle="},
        {"catbox", "run", "--bundle", ""},
        {"catbox", "run", "--bundle", "/nonexistent/catbox/bundle/path_for_test"},
    };

    for (const auto& args : invalid_cases) {
        CerrCapture capture;
        const catbox::ParseResult parsed = catbox::parse_run_args(args);
        CATBOX_EXPECT(parsed.status == catbox::ParseStatus::Error);
        CATBOX_EXPECT(!parsed.config.has_value());
        CATBOX_EXPECT(!capture.str().empty());
    }
}

bool contains_cap(const std::vector<std::string>& caps, std::string_view target) {
    for (const std::string& cap : caps) {
        if (cap == target) {
            return true;
        }
    }
    return false;
}

void test_capabilities_parsing_and_resolution() {
#if defined(__linux__) && defined(HAVE_LIBCAP)
    CATBOX_EXPECT(catbox::has_libcap_support());
#endif
    CATBOX_EXPECT(catbox::parse_capability_name("CAP_SYS_ADMIN") == 21);
    CATBOX_EXPECT(catbox::parse_capability_name("SYS_ADMIN") == 21);
    CATBOX_EXPECT(catbox::parse_capability_name("cap_net_bind_service") == 10);
    CATBOX_EXPECT(catbox::parse_capability_name("net_bind_service") == 10);
    CATBOX_EXPECT(catbox::parse_capability_name("CAP_CHOWN") == 0);
    CATBOX_EXPECT(catbox::parse_capability_name("CAP_CHECKPOINT_RESTORE") == 40);

    CATBOX_EXPECT(!catbox::parse_capability_name("").has_value());
    CATBOX_EXPECT(!catbox::parse_capability_name("CAP_").has_value());
    CATBOX_EXPECT(!catbox::parse_capability_name("CAP_FAKE_XYZ").has_value());
    CATBOX_EXPECT(!catbox::parse_capability_name("ALL").has_value());

    const std::vector<std::string> all_caps = catbox::all_known_capabilities();
    CATBOX_EXPECT(all_caps.size() == 41U);
    for (int cap_val = 0; cap_val <= 40; ++cap_val) {
        const std::string cap_name = catbox::capability_value_to_name(cap_val);
        CATBOX_EXPECT(!cap_name.empty());
        CATBOX_EXPECT(catbox::parse_capability_name(cap_name) == cap_val);
    }

    const catbox::OciCapabilities defaults = catbox::default_oci_capabilities();
    CATBOX_EXPECT(defaults.inheritable.empty());
    CATBOX_EXPECT(defaults.ambient.empty());
    CATBOX_EXPECT(contains_cap(defaults.effective, "CAP_CHOWN"));
    CATBOX_EXPECT(contains_cap(defaults.effective, "CAP_KILL"));
    CATBOX_EXPECT(contains_cap(defaults.effective, "CAP_NET_BIND_SERVICE"));
    CATBOX_EXPECT(contains_cap(defaults.effective, "CAP_AUDIT_WRITE"));
    CATBOX_EXPECT(!contains_cap(defaults.bounding, "CAP_SYS_ADMIN"));
    CATBOX_EXPECT(!contains_cap(defaults.bounding, "CAP_NET_ADMIN"));
    CATBOX_EXPECT(!contains_cap(defaults.bounding, "CAP_SYS_MODULE"));
    CATBOX_EXPECT(!contains_cap(defaults.bounding, "CAP_SYS_RAWIO"));
    CATBOX_EXPECT(!contains_cap(defaults.bounding, "CAP_SYS_PTRACE"));
    CATBOX_EXPECT(!contains_cap(defaults.bounding, "CAP_MKNOD"));
    CATBOX_EXPECT(!contains_cap(defaults.bounding, "CAP_DAC_READ_SEARCH"));
    CATBOX_EXPECT(!contains_cap(defaults.bounding, "CAP_BPF"));

    {
        const catbox::OciCapabilities empty_caps =
            catbox::resolve_capability_sets(std::nullopt, {"ALL"}, {});
        CATBOX_EXPECT(empty_caps.bounding.empty());
        CATBOX_EXPECT(empty_caps.effective.empty());
        CATBOX_EXPECT(empty_caps.inheritable.empty());
        CATBOX_EXPECT(empty_caps.permitted.empty());
        CATBOX_EXPECT(empty_caps.ambient.empty());
    }

    {
        const catbox::OciCapabilities minimal_caps = catbox::resolve_capability_sets(
            std::nullopt,
            {"all"},
            {"net_bind_service", "CAP_KILL"}
        );
        const std::vector<std::string> expected{"CAP_NET_BIND_SERVICE", "CAP_KILL"};
        CATBOX_EXPECT(minimal_caps.bounding == expected);
        CATBOX_EXPECT(minimal_caps.effective == expected);
        CATBOX_EXPECT(minimal_caps.permitted == expected);
        CATBOX_EXPECT(minimal_caps.inheritable.empty());
        CATBOX_EXPECT(minimal_caps.ambient.empty());
    }

    {
        const catbox::OciCapabilities dropped_kill =
            catbox::resolve_capability_sets(std::nullopt, {"KILL"}, {});
        CATBOX_EXPECT(!contains_cap(dropped_kill.bounding, "CAP_KILL"));
        CATBOX_EXPECT(!contains_cap(dropped_kill.effective, "CAP_KILL"));
        CATBOX_EXPECT(!contains_cap(dropped_kill.permitted, "CAP_KILL"));
        CATBOX_EXPECT(contains_cap(dropped_kill.effective, "CAP_NET_BIND_SERVICE"));
    }

    {
        const catbox::OciCapabilities added_admin =
            catbox::resolve_capability_sets(std::nullopt, {}, {"SYS_ADMIN"});
        CATBOX_EXPECT(contains_cap(added_admin.bounding, "CAP_SYS_ADMIN"));
        CATBOX_EXPECT(contains_cap(added_admin.effective, "CAP_SYS_ADMIN"));
        CATBOX_EXPECT(contains_cap(added_admin.permitted, "CAP_SYS_ADMIN"));
    }

    {
        const catbox::OciCapabilities added_all =
            catbox::resolve_capability_sets(std::nullopt, {"ALL"}, {"ALL"});
        CATBOX_EXPECT(!added_all.bounding.empty());
        CATBOX_EXPECT(added_all.bounding == added_all.effective);
        CATBOX_EXPECT(added_all.bounding == added_all.permitted);
    }

    {
        catbox::OciCapabilities bad_unknown;
        bad_unknown.bounding = {"CAP_NONEXISTENT"};
        bool threw = false;
        try {
            catbox::validate_capability_sets(bad_unknown);
        } catch (const std::runtime_error&) {
            threw = true;
        }
        CATBOX_EXPECT(threw);
        CATBOX_EXPECT(expect_parse_oci_throws(
            R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"],"capabilities":{"bounding":["CAP_NONEXISTENT"]}}})"
        ));
    }

    {
        catbox::OciCapabilities bad_eff;
        bad_eff.effective = {"CAP_KILL"};
        bool threw = false;
        try {
            catbox::validate_capability_sets(bad_eff);
        } catch (const std::runtime_error&) {
            threw = true;
        }
        CATBOX_EXPECT(threw);
        CATBOX_EXPECT(expect_parse_oci_throws(
            R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"],"capabilities":{"effective":["CAP_KILL"]}}})"
        ));
    }

    {
        catbox::OciCapabilities bad_amb;
        bad_amb.bounding = {"CAP_KILL"};
        bad_amb.permitted = {"CAP_KILL"};
        bad_amb.ambient = {"CAP_KILL"};
        bool threw = false;
        try {
            catbox::validate_capability_sets(bad_amb);
        } catch (const std::runtime_error&) {
            threw = true;
        }
        CATBOX_EXPECT(threw);
        CATBOX_EXPECT(expect_parse_oci_throws(
            R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"],"capabilities":{"bounding":["CAP_KILL"],"permitted":["CAP_KILL"],"ambient":["CAP_KILL"]}}})"
        ));
    }
}

void test_cli_capabilities_flags() {
    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--rootfs", "/tmp/r",
            "--cap-drop", "ALL", "--cap-add", "NET_BIND_SERVICE", "--cap-add=cap_kill",
            "/bin/sh"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.config.has_value());
        if (res.config.has_value() && res.config->capabilities.has_value()) {
            const std::vector<std::string> expected{"CAP_NET_BIND_SERVICE", "CAP_KILL"};
            CATBOX_EXPECT(res.config->capabilities->bounding == expected);
            CATBOX_EXPECT(res.config->capabilities->effective == expected);
            CATBOX_EXPECT(res.config->capabilities->permitted == expected);
        }
    }

    {
        const std::filesystem::path bundle_dir =
            std::filesystem::temp_directory_path() /
            ("catbox_cap_bundle_" + std::to_string(static_cast<long>(::getpid())));
        std::error_code ec;
        std::filesystem::remove_all(bundle_dir, ec);
        std::filesystem::create_directories(bundle_dir);
        TempDirGuard dir_guard(bundle_dir);

        const catbox::OciSpec spec = catbox::default_oci_spec();
        catbox::save_oci_spec_file(bundle_dir / "config.json", spec, true);

        const std::string bundle_str = bundle_dir.string();
        const std::vector<std::string_view> args{
            "catbox", "run", "--bundle", bundle_str, "--cap-drop", "NET_BIND_SERVICE"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.config.has_value());
        if (res.config.has_value() && res.config->capabilities.has_value()) {
            const std::vector<std::string> expected{"CAP_AUDIT_WRITE", "CAP_KILL"};
            CATBOX_EXPECT(res.config->capabilities->bounding == expected);
            CATBOX_EXPECT(res.config->capabilities->effective == expected);
            CATBOX_EXPECT(res.config->capabilities->permitted == expected);
        }
    }

    const std::vector<std::vector<std::string_view>> invalid_cases{
        {"catbox", "run", "--rootfs", "/tmp/r", "--cap-drop", "/bin/sh"},
        {"catbox", "run", "--rootfs", "/tmp/r", "--cap-drop"},
        {"catbox", "run", "--rootfs", "/tmp/r", "--cap-drop=", "/bin/sh"},
        {"catbox", "run", "--rootfs", "/tmp/r", "--cap-drop", "UNKNOWN_CAP", "/bin/sh"},
        {"catbox", "run", "--rootfs", "/tmp/r", "--cap-add", "/bin/sh"},
        {"catbox", "run", "--rootfs", "/tmp/r", "--cap-add"},
        {"catbox", "run", "--rootfs", "/tmp/r", "--cap-add=", "/bin/sh"},
        {"catbox", "run", "--rootfs", "/tmp/r", "--cap-add", "BAD_CAP", "/bin/sh"},
    };

    for (const auto& args : invalid_cases) {
        CerrCapture capture;
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Error);
        CATBOX_EXPECT(!res.config.has_value());
        CATBOX_EXPECT(!capture.str().empty());
    }
}

void test_cli_no_new_privileges_flags() {
    const catbox::ContainerConfig default_cfg;
    CATBOX_EXPECT(default_cfg.no_new_privileges);

    {
        const std::vector<std::string_view> args{"catbox", "run", "--rootfs", "/tmp/r", "/bin/sh"};
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.config.has_value() && res.config->no_new_privileges);
    }

    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--rootfs", "/tmp/r", "--no-new-privileges", "/bin/sh"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.config.has_value() && res.config->no_new_privileges);
    }

    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--rootfs", "/tmp/r", "--allow-new-privileges", "/bin/sh"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.config.has_value() && !res.config->no_new_privileges);
    }

    {
        CerrCapture capture;
        const std::vector<std::string_view> args{
            "catbox", "run", "--rootfs", "/tmp/r",
            "--no-new-privileges", "--allow-new-privileges", "/bin/sh"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Error);
        CATBOX_EXPECT(!res.config.has_value());
        CATBOX_EXPECT(!capture.str().empty());
    }

    const std::filesystem::path bundle_dir =
        std::filesystem::temp_directory_path() /
        ("catbox_nnp_bundle_" + std::to_string(static_cast<long>(::getpid())));
    std::error_code ec;
    std::filesystem::remove_all(bundle_dir, ec);
    std::filesystem::create_directories(bundle_dir);
    TempDirGuard dir_guard(bundle_dir);
    const std::string bundle_str = bundle_dir.string();

    catbox::OciSpec spec = catbox::default_oci_spec();
    spec.process.no_new_privileges = true;
    catbox::save_oci_spec_file(bundle_dir / "config.json", spec, true);

    {
        const std::vector<std::string_view> args{"catbox", "run", "--bundle", bundle_str};
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.config.has_value() && res.config->no_new_privileges);
    }

    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--bundle", bundle_str, "--allow-new-privileges"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.config.has_value() && !res.config->no_new_privileges);
    }

    spec.process.no_new_privileges = false;
    catbox::save_oci_spec_file(bundle_dir / "config.json", spec, true);

    {
        const std::vector<std::string_view> args{"catbox", "run", "--bundle", bundle_str};
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.config.has_value() && !res.config->no_new_privileges);
    }

    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--bundle", bundle_str, "--no-new-privileges"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.config.has_value() && res.config->no_new_privileges);
    }

    {
        CerrCapture capture;
        const std::vector<std::string_view> args{
            "catbox", "run", "--bundle", bundle_str,
            "--no-new-privileges", "--allow-new-privileges"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Error);
        CATBOX_EXPECT(!res.config.has_value());
        CATBOX_EXPECT(!capture.str().empty());
    }
}

void test_telemetry_uint64_parsing() {
    {
        const auto parsed = catbox::parse_cgroup_uint64("0");
        CATBOX_EXPECT(parsed.has_value() && *parsed == std::uint64_t{0});
    }
    {
        const auto parsed = catbox::parse_cgroup_uint64("0\n");
        CATBOX_EXPECT(parsed.has_value() && *parsed == std::uint64_t{0});
    }
    {
        const auto parsed = catbox::parse_cgroup_uint64("4096\n");
        CATBOX_EXPECT(parsed.has_value() && *parsed == std::uint64_t{4096});
    }
    {
        const auto parsed = catbox::parse_cgroup_uint64("  \t 123456789 \r\n");
        CATBOX_EXPECT(parsed.has_value() && *parsed == std::uint64_t{123456789});
    }
    {
        const auto parsed = catbox::parse_cgroup_uint64("18446744073709551615");
        CATBOX_EXPECT(parsed.has_value() && *parsed == std::uint64_t{18446744073709551615ULL});
    }

    const std::string_view invalid_cases[] = {
        "",
        "   \n\t\r  ",
        "-1",
        "+1",
        "max\n",
        "123abc",
        "12 34",
        "0x10",
        "18446744073709551616",
        "99999999999999999999999999"
    };

    for (const std::string_view raw : invalid_cases) {
        CATBOX_EXPECT(!catbox::parse_cgroup_uint64(raw).has_value());
    }
}

void test_telemetry_cpu_stat_parsing() {
    {
        const auto parsed = catbox::parse_cpu_stat(
            "usage_usec 12345\n"
            "user_usec 8000\n"
            "system_usec 4345\n"
        );
        CATBOX_EXPECT(parsed.has_value());
        CATBOX_EXPECT(parsed->has_any());
        CATBOX_EXPECT(parsed->usage_usec.has_value() && *parsed->usage_usec == std::uint64_t{12345});
        CATBOX_EXPECT(parsed->user_usec.has_value() && *parsed->user_usec == std::uint64_t{8000});
        CATBOX_EXPECT(parsed->system_usec.has_value() && *parsed->system_usec == std::uint64_t{4345});
        CATBOX_EXPECT(!parsed->nr_periods.has_value());
        CATBOX_EXPECT(!parsed->nr_throttled.has_value());
        CATBOX_EXPECT(!parsed->throttled_usec.has_value());
    }

    {
        const auto parsed = catbox::parse_cpu_stat(
            "\r\n"
            "  usage_usec\t987654\r\n"
            "user_usec 500000\n"
            "system_usec 487654\n"
            "core_sched.force_idle_usec 12\n"
            "nr_periods 42\n"
            "nr_throttled 7\n"
            "throttled_usec 25000\n"
            "nr_bursts 3\n"
            "burst_usec 100\n"
        );
        CATBOX_EXPECT(parsed.has_value());
        CATBOX_EXPECT(parsed->has_any());
        CATBOX_EXPECT(parsed->usage_usec.has_value() && *parsed->usage_usec == std::uint64_t{987654});
        CATBOX_EXPECT(parsed->user_usec.has_value() && *parsed->user_usec == std::uint64_t{500000});
        CATBOX_EXPECT(parsed->system_usec.has_value() && *parsed->system_usec == std::uint64_t{487654});
        CATBOX_EXPECT(parsed->nr_periods.has_value() && *parsed->nr_periods == std::uint64_t{42});
        CATBOX_EXPECT(parsed->nr_throttled.has_value() && *parsed->nr_throttled == std::uint64_t{7});
        CATBOX_EXPECT(parsed->throttled_usec.has_value() && *parsed->throttled_usec == std::uint64_t{25000});
    }

    {
        const auto parsed = catbox::parse_cpu_stat("usage_usec 0");
        CATBOX_EXPECT(parsed.has_value());
        CATBOX_EXPECT(parsed->has_any());
        CATBOX_EXPECT(parsed->usage_usec.has_value() && *parsed->usage_usec == std::uint64_t{0});
    }

    const std::string_view malformed_cases[] = {
        "",
        "   \n\t  \n",
        "unknown_metric 10\n",
        "usage_usec\n",
        "usage_usec 10 extra\n",
        "usage_usec -1\n",
        "usage_usec abc\n",
        "usage_usec 18446744073709551616\n",
        "usage_usec 10\nusage_usec 20\n",
        "usage_usec 10\nbad_line\n",
        "1bad_key 10\nusage_usec 10\n",
        std::string_view("usage_usec 10\0extra\n", 20),
        std::string_view("bad\0key 10\nusage_usec 10\n", 25)
    };

    for (const std::string_view raw : malformed_cases) {
        CATBOX_EXPECT(!catbox::parse_cpu_stat(raw).has_value());
    }
}

void test_telemetry_collect_cgroup_metrics() {
    {
        const std::filesystem::path dir =
            std::filesystem::temp_directory_path() /
            ("catbox_metrics_full_" + std::to_string(static_cast<long>(::getpid())));
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir);
        TempDirGuard dir_guard(dir);

        {
            std::ofstream out(dir / "cpu.stat");
            out << "usage_usec 54321\n"
                << "user_usec 30000\n"
                << "system_usec 24321\n"
                << "nr_periods 10\n"
                << "nr_throttled 2\n"
                << "throttled_usec 5000\n";
        }
        {
            std::ofstream out(dir / "memory.current");
            out << "1048576\n";
        }
        {
            std::ofstream out(dir / "memory.peak");
            out << "2097152\n";
        }
        {
            std::ofstream out(dir / "pids.current");
            out << "4\n";
        }
        {
            std::ofstream out(dir / "pids.peak");
            out << "9\n";
        }

        const catbox::CgroupMetrics metrics = catbox::collect_cgroup_metrics(dir, false);
        CATBOX_EXPECT(metrics.has_any());
        CATBOX_EXPECT(metrics.cpu.has_value());
        CATBOX_EXPECT(metrics.cpu->usage_usec.has_value() && *metrics.cpu->usage_usec == std::uint64_t{54321});
        CATBOX_EXPECT(metrics.cpu->user_usec.has_value() && *metrics.cpu->user_usec == std::uint64_t{30000});
        CATBOX_EXPECT(metrics.cpu->system_usec.has_value() && *metrics.cpu->system_usec == std::uint64_t{24321});
        CATBOX_EXPECT(metrics.cpu->nr_periods.has_value() && *metrics.cpu->nr_periods == std::uint64_t{10});
        CATBOX_EXPECT(metrics.cpu->nr_throttled.has_value() && *metrics.cpu->nr_throttled == std::uint64_t{2});
        CATBOX_EXPECT(metrics.cpu->throttled_usec.has_value() && *metrics.cpu->throttled_usec == std::uint64_t{5000});
        CATBOX_EXPECT(metrics.memory_current_bytes.has_value() && *metrics.memory_current_bytes == std::uint64_t{1048576});
        CATBOX_EXPECT(metrics.memory_peak_bytes.has_value() && *metrics.memory_peak_bytes == std::uint64_t{2097152});
        CATBOX_EXPECT(metrics.pids_current.has_value() && *metrics.pids_current == std::uint64_t{4});
        CATBOX_EXPECT(metrics.pids_peak.has_value() && *metrics.pids_peak == std::uint64_t{9});
    }

    {
        const std::filesystem::path dir =
            std::filesystem::temp_directory_path() /
            ("catbox_metrics_partial_" + std::to_string(static_cast<long>(::getpid())));
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir);
        TempDirGuard dir_guard(dir);

        {
            std::ofstream out(dir / "cpu.stat");
            out << "usage_usec 100\nuser_usec 60\nsystem_usec 40\n";
        }
        {
            std::ofstream out(dir / "memory.current");
            out << "4096\n";
        }
        {
            std::ofstream out(dir / "pids.current");
            out << "1\n";
        }

        CerrCapture capture;
        const catbox::CgroupMetrics metrics = catbox::collect_cgroup_metrics(dir, true);
        CATBOX_EXPECT(capture.str().empty());
        CATBOX_EXPECT(metrics.has_any());
        CATBOX_EXPECT(metrics.cpu.has_value() && metrics.cpu->usage_usec.has_value() && *metrics.cpu->usage_usec == std::uint64_t{100});
        CATBOX_EXPECT(metrics.memory_current_bytes.has_value() && *metrics.memory_current_bytes == std::uint64_t{4096});
        CATBOX_EXPECT(!metrics.memory_peak_bytes.has_value());
        CATBOX_EXPECT(metrics.pids_current.has_value() && *metrics.pids_current == std::uint64_t{1});
        CATBOX_EXPECT(!metrics.pids_peak.has_value());
    }

    {
        const std::filesystem::path dir =
            std::filesystem::temp_directory_path() /
            ("catbox_metrics_bad_" + std::to_string(static_cast<long>(::getpid())));
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir);
        TempDirGuard dir_guard(dir);

        {
            std::ofstream out(dir / "cpu.stat");
            out << "broken_line_without_value\n";
        }
        {
            std::ofstream out(dir / "memory.current");
            out << "not_a_number\n";
        }
        {
            std::ofstream out(dir / "pids.current");
            out << "3\n";
        }

        CerrCapture capture;
        const catbox::CgroupMetrics metrics = catbox::collect_cgroup_metrics(dir, true);
        CATBOX_EXPECT(!capture.str().empty());
        CATBOX_EXPECT(metrics.has_any());
        CATBOX_EXPECT(!metrics.cpu.has_value());
        CATBOX_EXPECT(!metrics.memory_current_bytes.has_value());
        CATBOX_EXPECT(metrics.pids_current.has_value() && *metrics.pids_current == std::uint64_t{3});
    }

    {
        const catbox::CgroupMetrics empty_path_metrics = catbox::collect_cgroup_metrics(std::filesystem::path{}, false);
        CATBOX_EXPECT(!empty_path_metrics.has_any());

        const std::filesystem::path missing_dir =
            std::filesystem::temp_directory_path() /
            ("catbox_metrics_missing_" + std::to_string(static_cast<long>(::getpid())));
        CerrCapture capture;
        const catbox::CgroupMetrics missing_metrics = catbox::collect_cgroup_metrics(missing_dir, true);
        CATBOX_EXPECT(capture.str().empty());
        CATBOX_EXPECT(!missing_metrics.has_any());
    }

    {
        const std::filesystem::path dir =
            std::filesystem::temp_directory_path() /
            ("catbox_metrics_special_" + std::to_string(static_cast<long>(::getpid())));
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir / "pids.current");
        TempDirGuard dir_guard(dir);

        {
            CerrCapture capture;
            const catbox::CgroupMetrics metrics = catbox::collect_cgroup_metrics(dir, true);
            CATBOX_EXPECT(!metrics.pids_current.has_value());
            CATBOX_EXPECT(capture.str().find("pids.current") != std::string::npos);
        }
        std::filesystem::remove(dir / "pids.current", ec);

        const std::filesystem::path mem_path = dir / "memory.current";
        if (::mkfifo(mem_path.c_str(), 0600) == 0) {
            CerrCapture capture;
            const catbox::CgroupMetrics metrics = catbox::collect_cgroup_metrics(dir, true);
            CATBOX_EXPECT(!metrics.memory_current_bytes.has_value());
            CATBOX_EXPECT(capture.str().find("memory.current") != std::string::npos);
            std::filesystem::remove(mem_path, ec);
        }

        {
            std::ofstream out(mem_path, std::ios::binary);
            out << std::string(1024U * 1024U + 16U, '1');
        }
        {
            CerrCapture capture;
            const catbox::CgroupMetrics metrics = catbox::collect_cgroup_metrics(dir, true);
            CATBOX_EXPECT(!metrics.memory_current_bytes.has_value());
            CATBOX_EXPECT(capture.str().find("memory.current") != std::string::npos);
        }
        std::filesystem::remove(mem_path, ec);
    }

    {
        const std::filesystem::path dir =
            std::filesystem::temp_directory_path() /
            ("catbox_metrics_symlink_" + std::to_string(static_cast<long>(::getpid())));
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir);
        TempDirGuard dir_guard(dir);

        const std::filesystem::path target_file = dir / "target.txt";
        {
            std::ofstream out(target_file);
            out << "4096\n";
        }

        std::error_code sym_ec;
        std::filesystem::create_symlink(target_file, dir / "memory.current", sym_ec);
        if (!sym_ec) {
            CerrCapture capture;
            const catbox::CgroupMetrics metrics = catbox::collect_cgroup_metrics(dir, true);
            CATBOX_EXPECT(!metrics.memory_current_bytes.has_value());
            CATBOX_EXPECT(!capture.str().empty());
        }
    }
}

void test_cgroup_manager_collect_metrics() {
    const std::filesystem::path tmp_root =
        std::filesystem::temp_directory_path() /
        ("catbox_cg_metrics_test_" + std::to_string(static_cast<long>(::getpid())));
    std::error_code ec;
    std::filesystem::remove_all(tmp_root, ec);
    std::filesystem::create_directories(tmp_root / "catbox");
    TempDirGuard dir_guard(tmp_root);

    {
        std::ofstream out(tmp_root / "catbox" / "cgroup.controllers");
        out << "cpu memory pids\n";
    }
    {
        std::ofstream out(tmp_root / "catbox" / "cgroup.subtree_control");
        out << "cpu memory pids\n";
    }

    const std::filesystem::path leaf_dir = tmp_root / "catbox" / "metrics-box";
    {
        catbox::CgroupManager cg("metrics-box", false, tmp_root, false);
        {
            std::ofstream out(cg.path() / "cpu.stat");
            out << "usage_usec 2500\nuser_usec 1500\nsystem_usec 1000\n";
        }
        {
            std::ofstream out(cg.path() / "memory.current");
            out << "65536\n";
        }
        {
            std::ofstream out(cg.path() / "memory.peak");
            out << "131072\n";
        }
        {
            std::ofstream out(cg.path() / "pids.current");
            out << "2\n";
        }
        {
            std::ofstream out(cg.path() / "pids.peak");
            out << "5\n";
        }

        const catbox::CgroupMetrics metrics = cg.collect_metrics();
        CATBOX_EXPECT(metrics.has_any());
        CATBOX_EXPECT(metrics.cpu.has_value() && metrics.cpu->usage_usec.has_value() && *metrics.cpu->usage_usec == std::uint64_t{2500});
        CATBOX_EXPECT(metrics.cpu.has_value() && metrics.cpu->user_usec.has_value() && *metrics.cpu->user_usec == std::uint64_t{1500});
        CATBOX_EXPECT(metrics.cpu.has_value() && metrics.cpu->system_usec.has_value() && *metrics.cpu->system_usec == std::uint64_t{1000});
        CATBOX_EXPECT(metrics.memory_current_bytes.has_value() && *metrics.memory_current_bytes == std::uint64_t{65536});
        CATBOX_EXPECT(metrics.memory_peak_bytes.has_value() && *metrics.memory_peak_bytes == std::uint64_t{131072});
        CATBOX_EXPECT(metrics.pids_current.has_value() && *metrics.pids_current == std::uint64_t{2});
        CATBOX_EXPECT(metrics.pids_peak.has_value() && *metrics.pids_peak == std::uint64_t{5});

        std::filesystem::remove(cg.path() / "cpu.stat", ec);
        std::filesystem::remove(cg.path() / "memory.current", ec);
        std::filesystem::remove(cg.path() / "memory.peak", ec);
        std::filesystem::remove(cg.path() / "pids.current", ec);
        std::filesystem::remove(cg.path() / "pids.peak", ec);

        catbox::CgroupManager moved_cg(std::move(cg));
        bool threw_inactive = false;
        try {
            (void)cg.collect_metrics();
        } catch (const std::runtime_error&) {
            threw_inactive = true;
        }
        CATBOX_EXPECT(threw_inactive);
    }

    CATBOX_EXPECT(!std::filesystem::exists(leaf_dir));
}

void test_telemetry_formatting_units() {
    CATBOX_EXPECT(catbox::format_bytes(std::uint64_t{0}) == "0 Б");
    CATBOX_EXPECT(catbox::format_bytes(std::uint64_t{1023}) == "1023 Б");
    CATBOX_EXPECT(catbox::format_bytes(std::uint64_t{1024}) == "1.00 KiB");
    CATBOX_EXPECT(catbox::format_bytes(std::uint64_t{1536}) == "1.50 KiB");
    CATBOX_EXPECT(catbox::format_bytes(std::uint64_t{262144}) == "256.00 KiB");
    CATBOX_EXPECT(catbox::format_bytes(std::uint64_t{1048575}) == "1.00 MiB");
    CATBOX_EXPECT(catbox::format_bytes(std::uint64_t{67108864}) == "64.00 MiB");
    CATBOX_EXPECT(catbox::format_bytes(std::uint64_t{1073741824}) == "1.00 GiB");
    CATBOX_EXPECT(catbox::format_bytes(std::uint64_t{1099511627776ULL}) == "1.00 TiB");
    CATBOX_EXPECT(catbox::format_bytes(std::uint64_t{18446744073709551615ULL}) == "16.00 EiB");

    CATBOX_EXPECT(catbox::format_duration_usec(std::uint64_t{0}) == "0 мкс");
    CATBOX_EXPECT(catbox::format_duration_usec(std::uint64_t{999}) == "999 мкс");
    CATBOX_EXPECT(catbox::format_duration_usec(std::uint64_t{1000}) == "1.00 мс");
    CATBOX_EXPECT(catbox::format_duration_usec(std::uint64_t{8438}) == "8.44 мс");
    CATBOX_EXPECT(catbox::format_duration_usec(std::uint64_t{999999}) == "1.00 с");
    CATBOX_EXPECT(catbox::format_duration_usec(std::uint64_t{1848301}) == "1.85 с");
    CATBOX_EXPECT(catbox::format_duration_usec(std::uint64_t{60000000}) == "60.00 с");
}

void test_telemetry_stats_text_and_json() {
    {
        catbox::ContainerRunStats stats;
        stats.container_id = "mybox";
        stats.exit_code = 0;
        stats.wall_time_usec = std::uint64_t{1234567};
        stats.memory_limit_bytes = std::uint64_t{67108864};
        stats.cpu_limit = catbox::CpuLimit{std::uint64_t{50000}, std::uint64_t{100000}};
        stats.pids_limit = std::uint64_t{32};
        catbox::CpuStatMetrics cpu;
        cpu.usage_usec = std::uint64_t{102644};
        cpu.user_usec = std::uint64_t{99564};
        cpu.system_usec = std::uint64_t{3080};
        cpu.nr_periods = std::uint64_t{20};
        cpu.nr_throttled = std::uint64_t{2};
        cpu.throttled_usec = std::uint64_t{25000};
        stats.metrics.cpu = cpu;
        stats.metrics.memory_current_bytes = std::uint64_t{262144};
        stats.metrics.memory_peak_bytes = std::uint64_t{262144};
        stats.metrics.pids_current = std::uint64_t{0};
        stats.metrics.pids_peak = std::uint64_t{4};

        const std::string text = catbox::format_container_stats_text(stats);
        CATBOX_EXPECT(text.find("--- Статистика контейнера (mybox) ---") != std::string::npos);
        CATBOX_EXPECT(text.find("Код возврата:       0\n") != std::string::npos);
        CATBOX_EXPECT(text.find("Время выполнения:   1.23 с (1234567 мкс)\n") != std::string::npos);
        CATBOX_EXPECT(text.find("CPU (всего):        102.64 мс (user: 99.56 мс, system: 3.08 мс)\n") != std::string::npos);
        CATBOX_EXPECT(text.find("Лимит CPU:          0.50 CPU (50000/100000 мкс)\n") != std::string::npos);
        CATBOX_EXPECT(text.find("Троттлинг CPU:      2 из 20 периодов (25.00 мс)\n") != std::string::npos);
        CATBOX_EXPECT(text.find("Память (пик):       256.00 KiB (262144 Б) / лимит 64.00 MiB (0.39%)\n") != std::string::npos);
        CATBOX_EXPECT(text.find("Память (текущая):   256.00 KiB (262144 Б)\n") != std::string::npos);
        CATBOX_EXPECT(text.find("Процессы (пик):     4 / лимит 32\n") != std::string::npos);
        CATBOX_EXPECT(text.find("Процессы (текущие): 0\n") != std::string::npos);

        const std::size_t first_nl = text.find('\n');
        const std::size_t last_nl = text.rfind('\n', text.size() - 2U);
        CATBOX_EXPECT(first_nl != std::string::npos && last_nl != std::string::npos);
        const std::string first_line = text.substr(0U, first_nl);
        const std::string last_line = text.substr(last_nl + 1U, text.size() - last_nl - 2U);
        std::size_t first_cps = 0U;
        for (const char ch : first_line) {
            if ((static_cast<unsigned char>(ch) & 0xC0U) != 0x80U) {
                ++first_cps;
            }
        }
        CATBOX_EXPECT(last_line == std::string(first_cps, '-'));

        const std::string pretty_json = catbox::format_container_stats_json(stats, 2);
        CATBOX_EXPECT(!pretty_json.empty() && pretty_json.back() == '\n');
        const nlohmann::json parsed = nlohmann::json::parse(pretty_json);
        CATBOX_EXPECT(parsed.at("containerId") == "mybox");
        CATBOX_EXPECT(parsed.at("exitCode") == 0);
        CATBOX_EXPECT(parsed.at("termSignal").is_null());
        CATBOX_EXPECT(parsed.at("wallTimeUsec") == std::uint64_t{1234567});
        CATBOX_EXPECT(parsed.at("limits").at("memoryBytes") == std::uint64_t{67108864});
        CATBOX_EXPECT(parsed.at("limits").at("cpuQuotaUsec") == std::uint64_t{50000});
        CATBOX_EXPECT(parsed.at("limits").at("cpuPeriodUsec") == std::uint64_t{100000});
        CATBOX_EXPECT(parsed.at("limits").at("pidsMax") == std::uint64_t{32});
        CATBOX_EXPECT(parsed.at("cpu").at("usageUsec") == std::uint64_t{102644});
        CATBOX_EXPECT(parsed.at("cpu").at("userUsec") == std::uint64_t{99564});
        CATBOX_EXPECT(parsed.at("cpu").at("systemUsec") == std::uint64_t{3080});
        CATBOX_EXPECT(parsed.at("cpu").at("nrPeriods") == std::uint64_t{20});
        CATBOX_EXPECT(parsed.at("cpu").at("nrThrottled") == std::uint64_t{2});
        CATBOX_EXPECT(parsed.at("cpu").at("throttledUsec") == std::uint64_t{25000});
        CATBOX_EXPECT(parsed.at("memory").at("currentBytes") == std::uint64_t{262144});
        CATBOX_EXPECT(parsed.at("memory").at("peakBytes") == std::uint64_t{262144});
        CATBOX_EXPECT(parsed.at("pids").at("current") == std::uint64_t{0});
        CATBOX_EXPECT(parsed.at("pids").at("peak") == std::uint64_t{4});

        const std::string compact_json = catbox::format_container_stats_json(stats, -1);
        CATBOX_EXPECT(!compact_json.empty() && compact_json.back() == '\n');
        CATBOX_EXPECT(compact_json.find('\n') == compact_json.size() - 1U);
        const nlohmann::json parsed_compact = nlohmann::json::parse(compact_json);
        CATBOX_EXPECT(parsed_compact == parsed);
    }

    {
        catbox::ContainerRunStats sparse;
        sparse.exit_code = 137;
        sparse.wall_time_usec = std::uint64_t{450};

        const std::string text_exit = catbox::format_container_stats_text(sparse);
        CATBOX_EXPECT(text_exit.find("--- Статистика контейнера (unknown) ---") != std::string::npos);
        CATBOX_EXPECT(text_exit.find("Код возврата:       137\n") != std::string::npos);
        CATBOX_EXPECT(text_exit.find("(сигнал 9)") == std::string::npos);
        CATBOX_EXPECT(text_exit.find("Время выполнения:   450 мкс\n") != std::string::npos);
        CATBOX_EXPECT(text_exit.find("CPU (всего):        н/д\n") != std::string::npos);
        CATBOX_EXPECT(text_exit.find("Лимит CPU:") == std::string::npos);
        CATBOX_EXPECT(text_exit.find("Троттлинг CPU:") == std::string::npos);
        CATBOX_EXPECT(text_exit.find("Память (пик):       н/д\n") != std::string::npos);
        CATBOX_EXPECT(text_exit.find("Память (текущая):   н/д\n") != std::string::npos);
        CATBOX_EXPECT(text_exit.find("Процессы (пик):     н/д\n") != std::string::npos);
        CATBOX_EXPECT(text_exit.find("Процессы (текущие): н/д\n") != std::string::npos);

        const nlohmann::json parsed_exit = nlohmann::json::parse(catbox::format_container_stats_json(sparse));
        CATBOX_EXPECT(parsed_exit.at("containerId") == "");
        CATBOX_EXPECT(parsed_exit.at("exitCode") == 137);
        CATBOX_EXPECT(parsed_exit.at("termSignal").is_null());
        CATBOX_EXPECT(parsed_exit.at("wallTimeUsec") == std::uint64_t{450});
        CATBOX_EXPECT(parsed_exit.at("limits").at("memoryBytes").is_null());
        CATBOX_EXPECT(parsed_exit.at("limits").at("cpuQuotaUsec").is_null());
        CATBOX_EXPECT(parsed_exit.at("limits").at("cpuPeriodUsec").is_null());
        CATBOX_EXPECT(parsed_exit.at("limits").at("pidsMax").is_null());
        CATBOX_EXPECT(parsed_exit.at("cpu").at("usageUsec").is_null());
        CATBOX_EXPECT(parsed_exit.at("memory").at("currentBytes").is_null());
        CATBOX_EXPECT(parsed_exit.at("memory").at("peakBytes").is_null());
        CATBOX_EXPECT(parsed_exit.at("pids").at("current").is_null());
        CATBOX_EXPECT(parsed_exit.at("pids").at("peak").is_null());

        sparse.term_signal = 9;
        sparse.memory_limit_bytes = std::uint64_t{8} * 1024U * 1024U * 1024U;
        sparse.metrics.memory_peak_bytes = std::uint64_t{256} * 1024U;
        sparse.cpu_limit = catbox::CpuLimit{std::uint64_t{1000}, std::uint64_t{1000000}};

        const std::string text_sig = catbox::format_container_stats_text(sparse);
        CATBOX_EXPECT(text_sig.find("Код возврата:       137 (сигнал 9)\n") != std::string::npos);
        CATBOX_EXPECT(text_sig.find("Лимит CPU:          <0.01 CPU (1000/1000000 мкс)\n") != std::string::npos);
        CATBOX_EXPECT(text_sig.find("Память (пик):       256.00 KiB (262144 Б) / лимит 8.00 GiB (<0.01%)\n") != std::string::npos);

        const nlohmann::json parsed_sig = nlohmann::json::parse(catbox::format_container_stats_json(sparse));
        CATBOX_EXPECT(parsed_sig.at("exitCode") == 137);
        CATBOX_EXPECT(parsed_sig.at("termSignal") == 9);
    }
}

void test_cli_stats_flags() {
    {
        const catbox::ContainerConfig default_cfg;
        CATBOX_EXPECT(default_cfg.stats_mode == catbox::StatsOutputMode::None);
    }

    {
        const std::vector<std::string_view> args{"catbox", "run", "--rootfs", "/tmp/r", "/bin/sh"};
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.config.has_value() && res.config->stats_mode == catbox::StatsOutputMode::None);
    }

    {
        const std::vector<std::string_view> args{"catbox", "run", "--stats", "--rootfs", "/tmp/r", "/bin/sh"};
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.config.has_value() && res.config->stats_mode == catbox::StatsOutputMode::Text);
    }

    {
        const std::vector<std::string_view> args{"catbox", "run", "--stats-json", "--rootfs", "/tmp/r", "/bin/sh"};
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.config.has_value() && res.config->stats_mode == catbox::StatsOutputMode::Json);
    }

    {
        CerrCapture capture;
        const std::vector<std::string_view> args{
            "catbox", "run", "--stats", "--stats-json", "--rootfs", "/tmp/r", "/bin/sh"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Error);
        CATBOX_EXPECT(!res.config.has_value());
        CATBOX_EXPECT(!capture.str().empty());
    }

    const std::filesystem::path bundle_dir =
        std::filesystem::temp_directory_path() /
        ("catbox_stats_bundle_" + std::to_string(static_cast<long>(::getpid())));
    std::error_code ec;
    std::filesystem::remove_all(bundle_dir, ec);
    std::filesystem::create_directories(bundle_dir);
    TempDirGuard dir_guard(bundle_dir);
    const std::string bundle_str = bundle_dir.string();

    catbox::save_oci_spec_file(bundle_dir / "config.json", catbox::default_oci_spec(), true);

    {
        const std::vector<std::string_view> args{"catbox", "run", "--bundle", bundle_str, "--stats"};
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.config.has_value() && res.config->stats_mode == catbox::StatsOutputMode::Text);
    }

    {
        const std::vector<std::string_view> args{"catbox", "run", "--bundle", bundle_str, "--stats-json"};
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.config.has_value() && res.config->stats_mode == catbox::StatsOutputMode::Json);
    }

    {
        CerrCapture capture;
        const std::vector<std::string_view> args{
            "catbox", "run", "--bundle", bundle_str, "--stats", "--stats-json"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Error);
        CATBOX_EXPECT(!res.config.has_value());
        CATBOX_EXPECT(!capture.str().empty());
    }
}

void test_network_mode_and_cli_flags() {
    CATBOX_EXPECT(catbox::parse_network_mode("none") == catbox::NetworkMode::None);
    CATBOX_EXPECT(catbox::parse_network_mode("NONE") == catbox::NetworkMode::None);
    CATBOX_EXPECT(catbox::parse_network_mode("host") == catbox::NetworkMode::Host);
    CATBOX_EXPECT(catbox::parse_network_mode("Host") == catbox::NetworkMode::Host);
    CATBOX_EXPECT(!catbox::parse_network_mode("").has_value());
    CATBOX_EXPECT(!catbox::parse_network_mode("bridge").has_value());

    {
        const std::vector<std::string_view> args{"catbox", "run", "--rootfs", "/tmp/r", "/bin/sh"};
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.config.has_value() && res.config->network_mode == catbox::NetworkMode::Host);
    }

    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--net", "none", "--rootfs", "/tmp/r", "/bin/sh"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.config.has_value() && res.config->network_mode == catbox::NetworkMode::None);
    }

    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--net=host", "--rootfs", "/tmp/r", "/bin/sh"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.config.has_value() && res.config->network_mode == catbox::NetworkMode::Host);
    }

    const std::vector<std::vector<std::string_view>> invalid_net{
        {"catbox", "run", "--net", "--rootfs", "/tmp/r", "/bin/sh"},
        {"catbox", "run", "--net=", "--rootfs", "/tmp/r", "/bin/sh"},
        {"catbox", "run", "--net", "bridge", "--rootfs", "/tmp/r", "/bin/sh"},
    };
    for (const auto& args : invalid_net) {
        CerrCapture capture;
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Error);
        CATBOX_EXPECT(!capture.str().empty());
    }

    const std::filesystem::path bundle_dir =
        std::filesystem::temp_directory_path() /
        ("catbox_net_bundle_" + std::to_string(static_cast<long>(::getpid())));
    std::error_code ec;
    std::filesystem::remove_all(bundle_dir, ec);
    std::filesystem::create_directories(bundle_dir);
    TempDirGuard dir_guard(bundle_dir);
    const std::string bundle_str = bundle_dir.string();

    catbox::save_oci_spec_file(bundle_dir / "config.json", catbox::default_oci_spec(), true);
    {
        const std::vector<std::string_view> args{"catbox", "run", "--bundle", bundle_str};
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.config.has_value() && res.config->network_mode == catbox::NetworkMode::None);
    }
    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--bundle", bundle_str, "--net", "host"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.config.has_value() && res.config->network_mode == catbox::NetworkMode::Host);
    }

    catbox::OciSpec host_spec = catbox::default_oci_spec();
    host_spec.linux_config.namespaces = {{"pid", ""}, {"mount", ""}, {"uts", ""}, {"ipc", ""}};
    catbox::save_oci_spec_file(bundle_dir / "config.json", host_spec, true);
    {
        const std::vector<std::string_view> args{"catbox", "run", "--bundle", bundle_str};
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.config.has_value() && res.config->network_mode == catbox::NetworkMode::Host);
    }
    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--bundle", bundle_str, "--net=none"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.config.has_value() && res.config->network_mode == catbox::NetworkMode::None);
    }
}

void test_rlimits_parsing_and_syscall() {
    {
        const auto rl = catbox::parse_rlimit_spec("nofile=1024");
        CATBOX_EXPECT(rl.has_value());
        if (rl.has_value()) {
            CATBOX_EXPECT(rl->type == "RLIMIT_NOFILE");
            CATBOX_EXPECT(rl->soft == std::uint64_t{1024});
            CATBOX_EXPECT(rl->hard == std::uint64_t{1024});
        }
    }
    {
        const auto rl = catbox::parse_rlimit_spec("RLIMIT_NOFILE=512:2048");
        CATBOX_EXPECT(rl.has_value());
        if (rl.has_value()) {
            CATBOX_EXPECT(rl->type == "RLIMIT_NOFILE");
            CATBOX_EXPECT(rl->soft == std::uint64_t{512});
            CATBOX_EXPECT(rl->hard == std::uint64_t{2048});
        }
    }
    {
        const auto rl = catbox::parse_rlimit_spec("core=0");
        CATBOX_EXPECT(rl.has_value());
        if (rl.has_value()) {
            CATBOX_EXPECT(rl->type == "RLIMIT_CORE");
            CATBOX_EXPECT(rl->soft == std::uint64_t{0});
            CATBOX_EXPECT(rl->hard == std::uint64_t{0});
        }
    }
    {
        const auto rl = catbox::parse_rlimit_spec("memlock=unlimited");
        CATBOX_EXPECT(rl.has_value());
        if (rl.has_value()) {
            CATBOX_EXPECT(rl->type == "RLIMIT_MEMLOCK");
            CATBOX_EXPECT(rl->soft == static_cast<std::uint64_t>(RLIM_INFINITY));
            CATBOX_EXPECT(rl->hard == static_cast<std::uint64_t>(RLIM_INFINITY));
        }
    }

    CATBOX_EXPECT(!catbox::parse_rlimit_spec("").has_value());
    CATBOX_EXPECT(!catbox::parse_rlimit_spec("nofile").has_value());
    CATBOX_EXPECT(!catbox::parse_rlimit_spec("nofile=").has_value());
    CATBOX_EXPECT(!catbox::parse_rlimit_spec("=1024").has_value());
    CATBOX_EXPECT(!catbox::parse_rlimit_spec("unknown=10").has_value());
    CATBOX_EXPECT(!catbox::parse_rlimit_spec("nofile=2048:1024").has_value());
    CATBOX_EXPECT(!catbox::parse_rlimit_spec("nofile=1:2:3").has_value());
    CATBOX_EXPECT(!catbox::parse_rlimit_spec("nofile=abc").has_value());

    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--rlimit", "nofile=64:128", "--rlimit=core=0",
            "--rlimit", "nofile=32:64", "--rootfs", "/tmp/r", "/bin/sh"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.config.has_value() && res.config->rlimits.size() == 2U);
        if (res.config.has_value() && res.config->rlimits.size() == 2U) {
            CATBOX_EXPECT(res.config->rlimits[0].type == "RLIMIT_NOFILE");
            CATBOX_EXPECT(res.config->rlimits[0].soft == std::uint64_t{32});
            CATBOX_EXPECT(res.config->rlimits[0].hard == std::uint64_t{64});
            CATBOX_EXPECT(res.config->rlimits[1].type == "RLIMIT_CORE");
            CATBOX_EXPECT(res.config->rlimits[1].hard == std::uint64_t{0});
        }
    }

    CATBOX_EXPECT(expect_parse_oci_throws(
        R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"],"rlimits":[{"type":"RLIMIT_NOFILE","soft":2048,"hard":1024}]}})"
    ));
    CATBOX_EXPECT(expect_parse_oci_throws(
        R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"],"rlimits":[{"type":"nofile","soft":10,"hard":10}]}})"
    ));
    CATBOX_EXPECT(expect_parse_oci_throws(
        R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"],"rlimits":[{"type":"RLIMIT_NOFILE","soft":10,"hard":10},{"type":"RLIMIT_NOFILE","soft":20,"hard":20}]}})"
    ));

    const pid_t pid = ::fork();
    CATBOX_EXPECT(pid >= 0);
    if (pid == 0) {
        bool ok = false;
        try {
            const std::vector<catbox::OciRlimit> limits{
                {"RLIMIT_CORE", 0U, 0U},
                {"RLIMIT_NOFILE", 64U, 32U}
            };
            catbox::apply_rlimits(limits, false);
            struct rlimit core_rl{};
            struct rlimit nofile_rl{};
            if (::getrlimit(RLIMIT_CORE, &core_rl) == 0 &&
                ::getrlimit(RLIMIT_NOFILE, &nofile_rl) == 0 &&
                core_rl.rlim_cur == 0 && core_rl.rlim_max == 0 &&
                nofile_rl.rlim_cur == 32 && nofile_rl.rlim_max == 64) {
                ok = true;
            }
        } catch (...) {
            ok = false;
        }
        ::_exit(ok ? 0 : 1);
    }
    if (pid > 0) {
        int status = 0;
        pid_t waited = -1;
        do {
            waited = ::waitpid(pid, &status, 0);
        } while (waited < 0 && errno == EINTR);
        CATBOX_EXPECT(waited == pid);
        CATBOX_EXPECT(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
}

void test_shm_and_masked_readonly_paths() {
    CATBOX_EXPECT(catbox::is_valid_container_abs_path("/proc/kcore"));
    CATBOX_EXPECT(catbox::is_valid_container_abs_path("/sys/firmware"));
    CATBOX_EXPECT(catbox::is_valid_container_abs_path("/a/.hidden/file"));
    CATBOX_EXPECT(!catbox::is_valid_container_abs_path(""));
    CATBOX_EXPECT(!catbox::is_valid_container_abs_path("proc/kcore"));
    CATBOX_EXPECT(!catbox::is_valid_container_abs_path("/proc/../etc/passwd"));
    CATBOX_EXPECT(!catbox::is_valid_container_abs_path("/proc/.."));
    CATBOX_EXPECT(!catbox::is_valid_container_abs_path(std::string_view("/proc\0/kcore", 12)));

    CATBOX_EXPECT(catbox::normalize_container_abs_path("/") == std::optional<std::string>("/"));
    CATBOX_EXPECT(catbox::normalize_container_abs_path("//") == std::optional<std::string>("/"));
    CATBOX_EXPECT(catbox::normalize_container_abs_path("/.") == std::optional<std::string>("/"));
    CATBOX_EXPECT(catbox::normalize_container_abs_path("/./") == std::optional<std::string>("/"));
    CATBOX_EXPECT(catbox::normalize_container_abs_path("/proc/kcore/") == std::optional<std::string>("/proc/kcore"));
    CATBOX_EXPECT(catbox::normalize_container_abs_path("/proc/./kcore//") == std::optional<std::string>("/proc/kcore"));
    CATBOX_EXPECT(catbox::normalize_container_abs_path("/a/.hidden/file") == std::optional<std::string>("/a/.hidden/file"));
    CATBOX_EXPECT(!catbox::normalize_container_abs_path("/proc/../etc").has_value());
    CATBOX_EXPECT(!catbox::normalize_container_abs_path("proc/kcore").has_value());
    CATBOX_EXPECT(!catbox::normalize_container_abs_path("").has_value());

    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--shm-size", "16M",
            "--mask-path", "/etc/secret/", "--mask-path", "/proc/kcore/",
            "--readonly-path=/var/lock/", "--readonly-path=/proc/sys/",
            "--rootfs", "/tmp/r", "/bin/sh"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.config.has_value());
        if (res.config.has_value()) {
            CATBOX_EXPECT(res.config->mount_dev_shm);
            CATBOX_EXPECT(res.config->shm_size_bytes == std::uint64_t{16} * 1024U * 1024U);
            CATBOX_EXPECT(res.config->masked_paths.size() == 12U);
            CATBOX_EXPECT(res.config->masked_paths.back() == "/etc/secret");
            CATBOX_EXPECT(res.config->readonly_paths.size() == 6U);
            CATBOX_EXPECT(res.config->readonly_paths.back() == "/var/lock");
        }
    }

    const std::vector<std::vector<std::string_view>> invalid_cases{
        {"catbox", "run", "--shm-size", "0", "--rootfs", "/tmp/r", "/bin/sh"},
        {"catbox", "run", "--shm-size", "100", "--rootfs", "/tmp/r", "/bin/sh"},
        {"catbox", "run", "--mask-path", "relative", "--rootfs", "/tmp/r", "/bin/sh"},
        {"catbox", "run", "--mask-path", "/a/../b", "--rootfs", "/tmp/r", "/bin/sh"},
        {"catbox", "run", "--mask-path", "/", "--rootfs", "/tmp/r", "/bin/sh"},
        {"catbox", "run", "--mask-path", "//", "--rootfs", "/tmp/r", "/bin/sh"},
        {"catbox", "run", "--mask-path", "/.", "--rootfs", "/tmp/r", "/bin/sh"},
        {"catbox", "run", "--mask-path", "/./", "--rootfs", "/tmp/r", "/bin/sh"},
        {"catbox", "run", "--readonly-path", "relative", "--rootfs", "/tmp/r", "/bin/sh"},
        {"catbox", "run", "--readonly-path", "/a/../b", "--rootfs", "/tmp/r", "/bin/sh"},
    };
    for (const auto& args : invalid_cases) {
        CerrCapture capture;
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Error);
        CATBOX_EXPECT(!capture.str().empty());
    }

    const std::string shm_spec_json = R"({
        "ociVersion": "1.0.2",
        "root": { "path": "rootfs" },
        "process": { "args": ["/bin/true"] },
        "mounts": [
            { "destination": "/proc", "type": "proc", "source": "proc" },
            { "destination": "/dev/shm", "type": "tmpfs", "source": "shm", "options": ["nosuid", "size=8M"] }
        ],
        "linux": {
            "maskedPaths": ["/proc/kcore", "/proc/kcore/", "/proc/./kcore"],
            "readonlyPaths": ["/proc/sys", "/proc/sys/"]
        }
    })";
    const catbox::OciSpec shm_spec = catbox::parse_oci_spec(shm_spec_json);
    const catbox::ContainerConfig shm_cfg =
        catbox::container_config_from_oci_spec(shm_spec, std::filesystem::temp_directory_path());
    CATBOX_EXPECT(shm_cfg.mount_dev_shm);
    CATBOX_EXPECT(shm_cfg.shm_size_bytes == std::uint64_t{8} * 1024U * 1024U);
    CATBOX_EXPECT(shm_cfg.masked_paths == std::vector<std::string>{"/proc/kcore"});
    CATBOX_EXPECT(shm_cfg.readonly_paths == std::vector<std::string>{"/proc/sys"});

    CATBOX_EXPECT(expect_parse_oci_throws(
        R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/true"]},"mounts":[{"destination":"/dev/shm","type":"tmpfs","source":"shm","options":["size=bad"]}]})"
    ));
    CATBOX_EXPECT(expect_parse_oci_throws(
        R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/true"]},"mounts":[{"destination":"/dev/shm/","type":"tmpfs","source":"shm","options":["size=bad"]}]})"
    ));
    CATBOX_EXPECT(expect_parse_oci_throws(
        R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/true"]},"mounts":[{"destination":"/proc/../etc","type":"proc","source":"proc"}]})"
    ));
    CATBOX_EXPECT(expect_parse_oci_throws(
        R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/true"],"cwd":"/tmp/../etc"}})"
    ));
    CATBOX_EXPECT(expect_parse_oci_throws(
        R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/true"]},"linux":{"maskedPaths":["/proc/../etc"]}})"
    ));
    CATBOX_EXPECT(expect_parse_oci_throws(
        R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/true"]},"linux":{"maskedPaths":["/"]}})"
    ));
    CATBOX_EXPECT(expect_parse_oci_throws(
        R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/true"]},"linux":{"maskedPaths":["//"]}})"
    ));
    CATBOX_EXPECT(expect_parse_oci_throws(
        R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/true"]},"linux":{"maskedPaths":["/."]}})"
    ));
    CATBOX_EXPECT(expect_parse_oci_throws(
        R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/true"]},"linux":{"maskedPaths":["/./"]}})"
    ));
    CATBOX_EXPECT(expect_parse_oci_throws(
        R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/true"]},"linux":{"readonlyPaths":["proc/sys"]}})"
    ));

    {
        const std::filesystem::path fake_root =
            std::filesystem::temp_directory_path() /
            ("catbox_mask_root_check_" + std::to_string(static_cast<long>(::getpid())));
        std::error_code ec;
        std::filesystem::remove_all(fake_root, ec);
        std::filesystem::create_directories(fake_root);
        TempDirGuard dir_guard(fake_root);
        for (const char* bad_mask : {"/", "//", "/.", "/./"}) {
            catbox::ContainerConfig cfg;
            cfg.rootfs_path = fake_root.string();
            cfg.command = {"/bin/true"};
            cfg.masked_paths = {bad_mask};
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

void test_seccomp_validation_and_bpf() {
    const catbox::OciSeccomp def = catbox::default_seccomp_profile();
    catbox::validate_seccomp_profile(def);
    const std::vector<catbox::SeccompFilterInstruction> def_prog = catbox::compile_seccomp_bpf(def);
    CATBOX_EXPECT(!def_prog.empty());
    CATBOX_EXPECT(def_prog.size() <= 4096U);

    const std::uint32_t native_arch = catbox::host_seccomp_audit_arch();
    const std::uint64_t zero_args[6] = {0, 0, 0, 0, 0, 0};

    const std::uint32_t foreign_arch = (native_arch == 0xC000003EU) ? 0x40000003U : 0xC000003EU;
    CATBOX_EXPECT(catbox::evaluate_seccomp_bpf(def_prog, 0, foreign_arch, zero_args) == 0x80000000U);

#if defined(__x86_64__)
    const std::uint32_t x32_res = catbox::evaluate_seccomp_bpf(def_prog, 0x40000001, native_arch, zero_args);
    CATBOX_EXPECT(x32_res == (0x00050000U | 1U));

    catbox::OciSeccomp x32_prof = def;
    x32_prof.architectures = {"SCMP_ARCH_X86_64", "SCMP_ARCH_X32"};
    const auto x32_prog = catbox::compile_seccomp_bpf(x32_prof);
    CATBOX_EXPECT(catbox::evaluate_seccomp_bpf(x32_prog, 0x40000001, native_arch, zero_args) == (0x00050000U | 1U));

    catbox::OciSeccomp log_prof;
    log_prof.default_action = "SCMP_ACT_LOG";
    const auto log_prog = catbox::compile_seccomp_bpf(log_prof);
    CATBOX_EXPECT(catbox::evaluate_seccomp_bpf(log_prog, 0x40000001, native_arch, zero_args) == (0x00050000U | 1U));
#endif

    const std::optional<int> nr_read = catbox::resolve_syscall_number("read");
    const std::optional<int> nr_write = catbox::resolve_syscall_number("write");
    const std::optional<int> nr_keyctl = catbox::resolve_syscall_number("keyctl");
    const std::optional<int> nr_mount = catbox::resolve_syscall_number("mount");
    const std::optional<int> nr_unshare = catbox::resolve_syscall_number("unshare");
    const std::optional<int> nr_rt_sigsuspend = catbox::resolve_syscall_number("rt_sigsuspend");
    const std::optional<int> nr_clone = catbox::resolve_syscall_number("clone");
    const std::optional<int> nr_clone3 = catbox::resolve_syscall_number("clone3");
    const std::optional<int> nr_io_uring_setup = catbox::resolve_syscall_number("io_uring_setup");
    const std::optional<int> nr_vhangup = catbox::resolve_syscall_number("vhangup");
    CATBOX_EXPECT(nr_read.has_value() && nr_write.has_value());
    CATBOX_EXPECT(nr_keyctl.has_value() && nr_mount.has_value() && nr_unshare.has_value());
    CATBOX_EXPECT(nr_rt_sigsuspend.has_value());
    CATBOX_EXPECT(nr_clone.has_value());

    if (nr_read.has_value() && nr_write.has_value() && nr_keyctl.has_value() &&
        nr_mount.has_value() && nr_unshare.has_value()) {
        CATBOX_EXPECT(catbox::evaluate_seccomp_bpf(def_prog, *nr_read, native_arch, zero_args) == 0x7fff0000U);
        CATBOX_EXPECT(catbox::evaluate_seccomp_bpf(def_prog, *nr_write, native_arch, zero_args) == 0x7fff0000U);
        CATBOX_EXPECT(catbox::evaluate_seccomp_bpf(def_prog, *nr_keyctl, native_arch, zero_args) == (0x00050000U | 1U));
        CATBOX_EXPECT(catbox::evaluate_seccomp_bpf(def_prog, *nr_mount, native_arch, zero_args) == (0x00050000U | 1U));
        CATBOX_EXPECT(catbox::evaluate_seccomp_bpf(def_prog, *nr_unshare, native_arch, zero_args) == (0x00050000U | 1U));
    }
    if (nr_io_uring_setup.has_value()) {
        CATBOX_EXPECT(catbox::evaluate_seccomp_bpf(def_prog, *nr_io_uring_setup, native_arch, zero_args) == (0x00050000U | 1U));
    }
    if (nr_vhangup.has_value()) {
        CATBOX_EXPECT(catbox::evaluate_seccomp_bpf(def_prog, *nr_vhangup, native_arch, zero_args) == (0x00050000U | 1U));
    }
    if (nr_clone3.has_value()) {
        CATBOX_EXPECT(catbox::evaluate_seccomp_bpf(def_prog, *nr_clone3, native_arch, zero_args) == (0x00050000U | static_cast<std::uint32_t>(ENOSYS)));
    }
    if (nr_clone.has_value()) {
        const std::uint64_t fork_args[6] = {static_cast<std::uint64_t>(SIGCHLD), 0ULL, 0ULL, 0ULL, 0ULL, 0ULL};
        const std::uint64_t thread_args[6] = {0x00000100ULL | 0x00010000ULL | 0x00000800ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL};
        const std::uint64_t newuser_args[6] = {0x10000000ULL | static_cast<std::uint64_t>(SIGCHLD), 0ULL, 0ULL, 0ULL, 0ULL, 0ULL};
        const std::uint64_t newns_args[6] = {0x00020000ULL | 0x40000000ULL | static_cast<std::uint64_t>(SIGCHLD), 0ULL, 0ULL, 0ULL, 0ULL, 0ULL};
        CATBOX_EXPECT(catbox::evaluate_seccomp_bpf(def_prog, *nr_clone, native_arch, fork_args) == 0x7fff0000U);
        CATBOX_EXPECT(catbox::evaluate_seccomp_bpf(def_prog, *nr_clone, native_arch, thread_args) == 0x7fff0000U);
        CATBOX_EXPECT(catbox::evaluate_seccomp_bpf(def_prog, *nr_clone, native_arch, newuser_args) == (0x00050000U | 1U));
        CATBOX_EXPECT(catbox::evaluate_seccomp_bpf(def_prog, *nr_clone, native_arch, newns_args) == (0x00050000U | 1U));
    }

    if (nr_read.has_value() && nr_write.has_value()) {
        catbox::OciSeccomp dup_prof;
        dup_prof.default_action = "SCMP_ACT_ALLOW";
        catbox::OciSeccompSyscall r1;
        r1.names = {"read", "write"};
        r1.action = "SCMP_ACT_ERRNO";
        r1.errno_ret = 1U;
        catbox::OciSeccompSyscall r2;
        r2.names = {"read"};
        r2.action = "SCMP_ACT_ALLOW";
        catbox::OciSeccompSyscall r3;
        r3.names = {"write"};
        r3.action = "SCMP_ACT_ERRNO";
        r3.errno_ret = 13U;
        dup_prof.syscalls = {r1, r2, r3};
        const auto dup_prog = catbox::compile_seccomp_bpf(dup_prof);
        CATBOX_EXPECT(catbox::evaluate_seccomp_bpf(dup_prog, *nr_read, native_arch, zero_args) == 0x7fff0000U);
        CATBOX_EXPECT(catbox::evaluate_seccomp_bpf(dup_prog, *nr_write, native_arch, zero_args) == (0x00050000U | 13U));
    }

    if (nr_write.has_value()) {
        const std::uint64_t big_val = 0x0000000200000100ULL;
        const struct {
            const char* op;
            std::uint64_t val;
            std::uint64_t val2;
            std::uint64_t match_arg;
            std::uint64_t miss_arg;
        } op_cases[] = {
            {"SCMP_CMP_EQ", big_val, 0ULL, big_val, big_val + 1ULL},
            {"SCMP_CMP_NE", big_val, 0ULL, big_val - 1ULL, big_val},
            {"SCMP_CMP_GT", big_val, 0ULL, big_val + 1ULL, big_val},
            {"SCMP_CMP_GE", big_val, 0ULL, big_val, big_val - 1ULL},
            {"SCMP_CMP_LT", big_val, 0ULL, 0x00000001FFFFFFFFULL, big_val},
            {"SCMP_CMP_LE", big_val, 0ULL, big_val, 0x0000000300000000ULL},
            {"SCMP_CMP_MASKED_EQ", 0x0000000F000000FFULL, 0x0000000200000005ULL,
             0x000000F212345605ULL, 0x000000F212345604ULL},
        };
        for (const auto& tc : op_cases) {
            catbox::OciSeccomp prof;
            prof.default_action = "SCMP_ACT_ALLOW";
            catbox::OciSeccompSyscall rule;
            rule.names = {"write"};
            rule.action = "SCMP_ACT_ERRNO";
            rule.errno_ret = 13U;
            rule.args.push_back(catbox::OciSeccompArg{1U, tc.val, tc.val2, tc.op});
            prof.syscalls.push_back(rule);
            const auto prog = catbox::compile_seccomp_bpf(prof);

            const std::uint64_t a_match[6] = {0ULL, tc.match_arg, 0ULL, 0ULL, 0ULL, 0ULL};
            const std::uint64_t a_miss[6] = {0ULL, tc.miss_arg, 0ULL, 0ULL, 0ULL, 0ULL};
            CATBOX_EXPECT(catbox::evaluate_seccomp_bpf(prog, *nr_write, native_arch, a_match) == (0x00050000U | 13U));
            CATBOX_EXPECT(catbox::evaluate_seccomp_bpf(prog, *nr_write, native_arch, a_miss) == 0x7fff0000U);
        }
    }

    {
        catbox::OciSeccomp allowlist;
        allowlist.default_action = "SCMP_ACT_ERRNO";
        allowlist.default_errno_ret = 1U;
        catbox::OciSeccompSyscall allow_rule;
        allow_rule.action = "SCMP_ACT_ALLOW";
        allow_rule.names = {
            "read", "write", "openat", "close", "fstat", "mmap", "mprotect", "munmap",
            "brk", "rt_sigaction", "rt_sigprocmask", "ioctl", "access", "pipe2", "dup2",
            "getpid", "clone", "execve", "exit", "exit_group", "wait4", "uname", "fcntl",
            "getcwd", "chdir", "getuid", "getgid", "geteuid", "getegid", "futex", "getrandom",
            "foreign_arch_fake_syscall"
        };
        allowlist.syscalls.push_back(allow_rule);
        const auto prog = catbox::compile_seccomp_bpf(allowlist);
        CATBOX_EXPECT(prog.size() <= 4096U);
        if (nr_read.has_value() && nr_mount.has_value()) {
            CATBOX_EXPECT(catbox::evaluate_seccomp_bpf(prog, *nr_read, native_arch, zero_args) == 0x7fff0000U);
            CATBOX_EXPECT(catbox::evaluate_seccomp_bpf(prog, *nr_mount, native_arch, zero_args) == (0x00050000U | 1U));
        }
    }

    CATBOX_EXPECT(expect_parse_oci_throws(
        R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"seccomp":{"defaultAction":"SCMP_ACT_BAD"}}})"
    ));
    CATBOX_EXPECT(expect_parse_oci_throws(
        R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"seccomp":{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":[],"action":"SCMP_ACT_ERRNO"}]}}})"
    ));
    CATBOX_EXPECT(expect_parse_oci_throws(
        R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"seccomp":{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["UPPER"],"action":"SCMP_ACT_ERRNO"}]}}})"
    ));
    CATBOX_EXPECT(expect_parse_oci_throws(
        R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"seccomp":{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["read"],"action":"SCMP_ACT_ERRNO","args":[{"index":6,"value":0,"op":"SCMP_CMP_EQ"}]}]}}})"
    ));
    CATBOX_EXPECT(expect_parse_oci_throws(
        R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"seccomp":{"defaultAction":"SCMP_ACT_NOTIFY"}}})"
    ));
    CATBOX_EXPECT(expect_parse_oci_throws(
        R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"seccomp":{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["read"],"action":"SCMP_ACT_NOTIFY"}]}}})"
    ));
    CATBOX_EXPECT(expect_parse_oci_throws(
        R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"seccomp":{"defaultAction":"SCMP_ACT_ERRNO","defaultErrnoRet":4096}}})"
    ));
    CATBOX_EXPECT(expect_parse_oci_throws(
        R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"seccomp":{"defaultAction":"SCMP_ACT_TRACE","defaultErrnoRet":65536}}})"
    ));

    {
        const catbox::OciSeccomp wrapped = catbox::parse_seccomp_profile_json(
            R"({"seccomp":{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[
                {"names":["read"],"action":"SCMP_ACT_KILL_PROCESS"},
                {"names":["write"],"action":"SCMP_ACT_KILL_THREAD"},
                {"names":["close"],"action":"SCMP_ACT_TRAP"},
                {"names":["getpid"],"action":"SCMP_ACT_LOG"},
                {"names":["getuid"],"action":"SCMP_ACT_TRACE","errnoRet":5000}
            ]}})"
        );
        const auto wprog = catbox::compile_seccomp_bpf(wrapped);
        const auto nr_close = catbox::resolve_syscall_number("close");
        const auto nr_getpid = catbox::resolve_syscall_number("getpid");
        const auto nr_getuid = catbox::resolve_syscall_number("getuid");
        if (nr_read.has_value() && nr_write.has_value() && nr_close.has_value() &&
            nr_getpid.has_value() && nr_getuid.has_value()) {
            CATBOX_EXPECT(catbox::evaluate_seccomp_bpf(wprog, *nr_read, native_arch, zero_args) == 0x80000000U);
            CATBOX_EXPECT(catbox::evaluate_seccomp_bpf(wprog, *nr_write, native_arch, zero_args) == 0x00000000U);
            CATBOX_EXPECT(catbox::evaluate_seccomp_bpf(wprog, *nr_close, native_arch, zero_args) == 0x00030000U);
            CATBOX_EXPECT(catbox::evaluate_seccomp_bpf(wprog, *nr_getpid, native_arch, zero_args) == 0x7ffc0000U);
            CATBOX_EXPECT(catbox::evaluate_seccomp_bpf(wprog, *nr_getuid, native_arch, zero_args) == (0x7ff00000U | 5000U));
        }

        catbox::OciSeccomp foreign_only;
        foreign_only.default_action = "SCMP_ACT_ALLOW";
        foreign_only.architectures = {"SCMP_ARCH_S390X"};
        bool threw_arch = false;
        try {
            (void)catbox::compile_seccomp_bpf(foreign_only);
        } catch (const std::runtime_error&) {
            threw_arch = true;
        }
        CATBOX_EXPECT(threw_arch);
    }

    const std::filesystem::path sec_file =
        std::filesystem::temp_directory_path() /
        ("catbox_seccomp_test_" + std::to_string(static_cast<long>(::getpid())) + ".json");
    {
        std::ofstream out(sec_file);
        out << R"({"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["getpriority"],"action":"SCMP_ACT_ERRNO","errnoRet":13}]})" << "\n";
    }
    TempFileGuard sec_guard(sec_file);
    const std::string sec_path_str = sec_file.string();

    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--seccomp", sec_path_str, "--rootfs", "/tmp/r", "/bin/sh"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.config.has_value() && res.config->seccomp.has_value());
    }
    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--no-seccomp", "--rootfs", "/tmp/r", "/bin/sh"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Ok);
        CATBOX_EXPECT(res.config.has_value() && !res.config->seccomp.has_value());
    }
    {
        CerrCapture capture;
        const std::vector<std::string_view> args{
            "catbox", "run", "--seccomp", sec_path_str, "--no-seccomp", "--rootfs", "/tmp/r", "/bin/sh"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        CATBOX_EXPECT(res.status == catbox::ParseStatus::Error);
        CATBOX_EXPECT(!capture.str().empty());
    }

    {
        const std::filesystem::path huge_sec =
            std::filesystem::temp_directory_path() /
            ("catbox_huge_seccomp_" + std::to_string(static_cast<long>(::getpid())) + ".json");
        {
            std::ofstream out(huge_sec, std::ios::binary);
            const std::string chunk(65536U, ' ');
            for (std::size_t i = 0; i < 65U; ++i) {
                out.write(chunk.data(), static_cast<std::streamsize>(chunk.size()));
            }
        }
        TempFileGuard huge_guard(huge_sec);
        bool threw_huge = false;
        try {
            (void)catbox::load_seccomp_profile_file(huge_sec);
        } catch (const std::runtime_error&) {
            threw_huge = true;
        }
        CATBOX_EXPECT(threw_huge);
    }

    const pid_t pid = ::fork();
    CATBOX_EXPECT(pid >= 0);
    if (pid == 0) {
        bool ok = false;
        try {
            catbox::apply_no_new_privileges(false);
            catbox::apply_seccomp_profile(catbox::default_seccomp_profile(), false);
            errno = 0;
#ifdef SYS_keyctl
            const long rc = ::syscall(SYS_keyctl, 0L, 0L, 0L, 0L, 0L);
            if (rc < 0 && errno == EPERM && ::getpid() > 0) {
                ok = true;
            }
#else
            ok = (::getpid() > 0);
#endif
        } catch (...) {
            ok = false;
        }
        ::_exit(ok ? 0 : 1);
    }
    if (pid > 0) {
        int status = 0;
        pid_t waited = -1;
        do {
            waited = ::waitpid(pid, &status, 0);
        } while (waited < 0 && errno == EINTR);
        CATBOX_EXPECT(waited == pid);
        CATBOX_EXPECT(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
}

}

int main() {
    test_hostname_validation();
    test_container_id_validation();
    test_memory_limit_parsing();
    test_cpu_limit_parsing();
    test_pids_limit_parsing();
    test_user_spec_parsing();
    test_cli_parsing_valid();
    test_cli_parsing_errors();
    test_sync_pipe();
    test_cgroup_manager();
    test_cgroup_controller_parsing();
    test_cgroup_controller_delegation();
    test_cgroup_memory_limit();
    test_cgroup_cpu_limit();
    test_cgroup_pids_limit();
    test_telemetry_uint64_parsing();
    test_telemetry_cpu_stat_parsing();
    test_telemetry_collect_cgroup_metrics();
    test_cgroup_manager_collect_metrics();
    test_telemetry_formatting_units();
    test_telemetry_stats_text_and_json();
    test_cli_stats_flags();
    test_spawn_validation();
    test_no_new_privileges_syscall();
    test_default_dev_nodes();
    test_oci_default_spec_and_serialization();
    test_oci_spec_parsing_custom();
    test_oci_spec_parsing_errors();
    test_oci_spec_file_io();
    test_spec_cli_parsing_valid();
    test_spec_cli_parsing_errors();
    test_oci_bundle_to_container_config();
    test_run_cli_bundle_parsing();
    test_capabilities_parsing_and_resolution();
    test_cli_capabilities_flags();
    test_cli_no_new_privileges_flags();
    test_network_mode_and_cli_flags();
    test_rlimits_parsing_and_syscall();
    test_shm_and_masked_readonly_paths();
    test_seccomp_validation_and_bpf();

    std::cout << "catbox_tests: пройдено " << g_passed << ", провалено " << g_failed << "\n";
    return g_failed == 0 ? 0 : 1;
}
