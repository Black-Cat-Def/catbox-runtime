#include "capabilities.hpp"
#include "isolation.hpp"
#include "seccomp.hpp"
#include "sync.hpp"
#include "test_helpers.hpp"

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <vector>

#ifndef PR_GET_NO_NEW_PRIVS
#define PR_GET_NO_NEW_PRIVS 39
#endif

namespace {

using catbox_test::TempDirFixture;
using catbox_test::expect_child_succeeds;

bool contains_cap(const std::vector<std::string>& caps, std::string_view target) {
    return std::find(caps.begin(), caps.end(), target) != caps.end();
}

TEST(SyncPipeTest, CloexecMoveAndProceed) {
    catbox::SyncPipe sync_pipe;
    const int read_flags = ::fcntl(sync_pipe.read_fd(), F_GETFD);
    const int write_flags = ::fcntl(sync_pipe.write_fd(), F_GETFD);
    EXPECT_GE(read_flags, 0);
    EXPECT_NE(read_flags & FD_CLOEXEC, 0);
    EXPECT_GE(write_flags, 0);
    EXPECT_NE(write_flags & FD_CLOEXEC, 0);

    catbox::SyncPipe moved_pipe(std::move(sync_pipe));
    EXPECT_EQ(sync_pipe.read_fd(), -1);
    EXPECT_EQ(sync_pipe.write_fd(), -1);
    EXPECT_GE(moved_pipe.read_fd(), 0);
    EXPECT_GE(moved_pipe.write_fd(), 0);

    EXPECT_NO_THROW(moved_pipe.notify_proceed());
    EXPECT_NO_THROW(moved_pipe.wait_proceed());
}

TEST(SyncPipeTest, WaitThrowsOnClosedWriteEnd) {
    catbox::SyncPipe sync_pipe;
    sync_pipe.close_write();
    EXPECT_THROW(sync_pipe.wait_proceed(), std::runtime_error);
}

TEST(SyncPipeTest, CrossProcessForkSynchronization) {
    catbox::SyncPipe sync_pipe;
    std::cout.flush();
    std::cerr.flush();
    const pid_t child_pid = ::fork();
    ASSERT_GE(child_pid, 0);

    if (child_pid == 0) {
        sync_pipe.close_write();
        try {
            sync_pipe.wait_proceed();
            ::_exit(0);
        } catch (...) {
            ::_exit(2);
        }
    }

    sync_pipe.close_read();
    sync_pipe.notify_proceed();
    sync_pipe.close_write();

    int child_status = 0;
    pid_t waited = -1;
    do {
        waited = ::waitpid(child_pid, &child_status, 0);
    } while (waited < 0 && errno == EINTR);

    ASSERT_EQ(waited, child_pid);
    EXPECT_TRUE(WIFEXITED(child_status));
    EXPECT_EQ(WEXITSTATUS(child_status), 0);
}

class IsolationTest : public TempDirFixture {};

TEST_F(IsolationTest, SpawnValidationAndStaleStatsReset) {
    {
        catbox::ContainerConfig cfg;
        cfg.rootfs_path = "/";
        cfg.command = {"/bin/true"};
        EXPECT_THROW((void)catbox::spawn_container_process(cfg), std::runtime_error);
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

        EXPECT_THROW(
            (void)catbox::spawn_container_process(cfg, &stale_metrics, &stale_stats),
            std::runtime_error
        );
        EXPECT_FALSE(stale_metrics.has_any());
        EXPECT_TRUE(stale_stats.container_id.empty());
        EXPECT_EQ(stale_stats.exit_code, 0);
        EXPECT_FALSE(stale_stats.term_signal.has_value());
        EXPECT_EQ(stale_stats.wall_time_usec, std::uint64_t{0});
        EXPECT_FALSE(stale_stats.metrics.has_any());
    }

    {
        const std::filesystem::path file_path = temp_dir() / "not_a_dir";
        {
            std::ofstream out(file_path);
            out << "test\n";
        }
        catbox::ContainerConfig cfg;
        cfg.rootfs_path = file_path.string();
        cfg.command = {"/bin/true"};
        EXPECT_THROW((void)catbox::spawn_container_process(cfg), std::runtime_error);
    }

    {
        const std::filesystem::path fake_dir = make_subdir("fake_rootfs");

        catbox::ContainerConfig empty_cmd;
        empty_cmd.rootfs_path = fake_dir.string();
        EXPECT_THROW((void)catbox::spawn_container_process(empty_cmd), std::runtime_error);

        catbox::ContainerConfig empty_argv0 = empty_cmd;
        empty_argv0.command = {""};
        EXPECT_THROW((void)catbox::spawn_container_process(empty_argv0), std::runtime_error);

        catbox::ContainerConfig nul_cmd = empty_cmd;
        nul_cmd.command = {std::string("/bin/sh\0x", 9)};
        EXPECT_THROW((void)catbox::spawn_container_process(nul_cmd), std::runtime_error);

        catbox::ContainerConfig bad_host = empty_cmd;
        bad_host.command = {"/bin/true"};
        bad_host.hostname = "-bad-host";
        EXPECT_THROW((void)catbox::spawn_container_process(bad_host), std::runtime_error);

        catbox::ContainerConfig bad_cwd = empty_cmd;
        bad_cwd.command = {"/bin/true"};
        bad_cwd.working_dir = "relative/dir";
        EXPECT_THROW((void)catbox::spawn_container_process(bad_cwd), std::runtime_error);

        catbox::ContainerConfig trav_cwd = empty_cmd;
        trav_cwd.command = {"/bin/true"};
        trav_cwd.working_dir = "/tmp/../etc";
        EXPECT_THROW((void)catbox::spawn_container_process(trav_cwd), std::runtime_error);
    }
}

TEST_F(IsolationTest, SpawnRejectsRootMaskedPath) {
    const std::filesystem::path fake_root = make_subdir("mask_root_check");
    for (const char* bad_mask : {"/", "//", "/.", "/./"}) {
        catbox::ContainerConfig cfg;
        cfg.rootfs_path = fake_root.string();
        cfg.command = {"/bin/true"};
        cfg.masked_paths = {bad_mask};
        EXPECT_THROW((void)catbox::spawn_container_process(cfg), std::runtime_error) << bad_mask;
    }
}

TEST(IsolationSyscallTest, NoNewPrivilegesSyscall) {
    expect_child_succeeds([]() {
        catbox::apply_no_new_privileges(false);
        return ::prctl(PR_GET_NO_NEW_PRIVS, 0UL, 0UL, 0UL, 0UL) == 1;
    });
}

TEST(IsolationSyscallTest, DefaultDevNodes) {
    const std::vector<catbox::DeviceNodeSpec> nodes = catbox::default_dev_nodes();
    ASSERT_EQ(nodes.size(), 6U);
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
        EXPECT_EQ(nodes[i].name, expected[i].name);
        EXPECT_EQ(nodes[i].major, expected[i].major);
        EXPECT_EQ(nodes[i].minor, expected[i].minor);
        EXPECT_EQ(nodes[i].mode, 0666U);
    }
}

TEST(IsolationSyscallTest, ApplyRlimitsSyscall) {
    expect_child_succeeds([]() {
        const std::vector<catbox::OciRlimit> limits{
            {"RLIMIT_CORE", 0U, 0U},
            {"RLIMIT_NOFILE", 64U, 32U}
        };
        catbox::apply_rlimits(limits, false);
        struct rlimit core_rl{};
        struct rlimit nofile_rl{};
        return ::getrlimit(RLIMIT_CORE, &core_rl) == 0 &&
            ::getrlimit(RLIMIT_NOFILE, &nofile_rl) == 0 &&
            core_rl.rlim_cur == 0 && core_rl.rlim_max == 0 &&
            nofile_rl.rlim_cur == 32 && nofile_rl.rlim_max == 64;
    });
}

TEST(CapabilitiesTest, ParsingAllKnownAndDefaults) {
#if defined(__linux__) && defined(HAVE_LIBCAP)
    EXPECT_TRUE(catbox::has_libcap_support());
#endif
    EXPECT_EQ(catbox::parse_capability_name("CAP_SYS_ADMIN"), 21);
    EXPECT_EQ(catbox::parse_capability_name("SYS_ADMIN"), 21);
    EXPECT_EQ(catbox::parse_capability_name("cap_net_bind_service"), 10);
    EXPECT_EQ(catbox::parse_capability_name("net_bind_service"), 10);
    EXPECT_EQ(catbox::parse_capability_name("CAP_CHOWN"), 0);
    EXPECT_EQ(catbox::parse_capability_name("CAP_CHECKPOINT_RESTORE"), 40);

    EXPECT_FALSE(catbox::parse_capability_name("").has_value());
    EXPECT_FALSE(catbox::parse_capability_name("CAP_").has_value());
    EXPECT_FALSE(catbox::parse_capability_name("CAP_FAKE_XYZ").has_value());
    EXPECT_FALSE(catbox::parse_capability_name("ALL").has_value());

    const std::vector<std::string> all_caps = catbox::all_known_capabilities();
    EXPECT_EQ(all_caps.size(), 41U);
    for (int cap_val = 0; cap_val <= 40; ++cap_val) {
        const std::string cap_name = catbox::capability_value_to_name(cap_val);
        EXPECT_FALSE(cap_name.empty());
        EXPECT_EQ(catbox::parse_capability_name(cap_name), cap_val);
    }

    const catbox::OciCapabilities defaults = catbox::default_oci_capabilities();
    EXPECT_TRUE(defaults.inheritable.empty());
    EXPECT_TRUE(defaults.ambient.empty());
    EXPECT_TRUE(contains_cap(defaults.effective, "CAP_CHOWN"));
    EXPECT_TRUE(contains_cap(defaults.effective, "CAP_KILL"));
    EXPECT_TRUE(contains_cap(defaults.effective, "CAP_NET_BIND_SERVICE"));
    EXPECT_TRUE(contains_cap(defaults.effective, "CAP_AUDIT_WRITE"));
    EXPECT_FALSE(contains_cap(defaults.bounding, "CAP_SYS_ADMIN"));
    EXPECT_FALSE(contains_cap(defaults.bounding, "CAP_NET_ADMIN"));
    EXPECT_FALSE(contains_cap(defaults.bounding, "CAP_SYS_MODULE"));
    EXPECT_FALSE(contains_cap(defaults.bounding, "CAP_SYS_RAWIO"));
    EXPECT_FALSE(contains_cap(defaults.bounding, "CAP_SYS_PTRACE"));
    EXPECT_FALSE(contains_cap(defaults.bounding, "CAP_MKNOD"));
    EXPECT_FALSE(contains_cap(defaults.bounding, "CAP_DAC_READ_SEARCH"));
    EXPECT_FALSE(contains_cap(defaults.bounding, "CAP_BPF"));
}

TEST(CapabilitiesTest, ResolutionDropAndAdd) {
    {
        const catbox::OciCapabilities empty_caps =
            catbox::resolve_capability_sets(std::nullopt, {"ALL"}, {});
        EXPECT_TRUE(empty_caps.bounding.empty());
        EXPECT_TRUE(empty_caps.effective.empty());
        EXPECT_TRUE(empty_caps.inheritable.empty());
        EXPECT_TRUE(empty_caps.permitted.empty());
        EXPECT_TRUE(empty_caps.ambient.empty());
    }

    {
        const catbox::OciCapabilities minimal_caps = catbox::resolve_capability_sets(
            std::nullopt,
            {"all"},
            {"net_bind_service", "CAP_KILL"}
        );
        const std::vector<std::string> expected{"CAP_NET_BIND_SERVICE", "CAP_KILL"};
        EXPECT_EQ(minimal_caps.bounding, expected);
        EXPECT_EQ(minimal_caps.effective, expected);
        EXPECT_EQ(minimal_caps.permitted, expected);
        EXPECT_TRUE(minimal_caps.inheritable.empty());
        EXPECT_TRUE(minimal_caps.ambient.empty());
    }

    {
        const catbox::OciCapabilities dropped_kill =
            catbox::resolve_capability_sets(std::nullopt, {"KILL"}, {});
        EXPECT_FALSE(contains_cap(dropped_kill.bounding, "CAP_KILL"));
        EXPECT_FALSE(contains_cap(dropped_kill.effective, "CAP_KILL"));
        EXPECT_FALSE(contains_cap(dropped_kill.permitted, "CAP_KILL"));
        EXPECT_TRUE(contains_cap(dropped_kill.effective, "CAP_NET_BIND_SERVICE"));
    }

    {
        const catbox::OciCapabilities added_admin =
            catbox::resolve_capability_sets(std::nullopt, {}, {"SYS_ADMIN"});
        EXPECT_TRUE(contains_cap(added_admin.bounding, "CAP_SYS_ADMIN"));
        EXPECT_TRUE(contains_cap(added_admin.effective, "CAP_SYS_ADMIN"));
        EXPECT_TRUE(contains_cap(added_admin.permitted, "CAP_SYS_ADMIN"));
    }

    {
        const catbox::OciCapabilities added_all =
            catbox::resolve_capability_sets(std::nullopt, {"ALL"}, {"ALL"});
        EXPECT_FALSE(added_all.bounding.empty());
        EXPECT_EQ(added_all.bounding, added_all.effective);
        EXPECT_EQ(added_all.bounding, added_all.permitted);
    }
}

TEST(CapabilitiesTest, ValidationRejectsInvalidSets) {
    {
        catbox::OciCapabilities bad_unknown;
        bad_unknown.bounding = {"CAP_NONEXISTENT"};
        EXPECT_THROW(catbox::validate_capability_sets(bad_unknown), std::runtime_error);
    }
    {
        catbox::OciCapabilities bad_eff;
        bad_eff.effective = {"CAP_KILL"};
        EXPECT_THROW(catbox::validate_capability_sets(bad_eff), std::runtime_error);
    }
    {
        catbox::OciCapabilities bad_amb;
        bad_amb.bounding = {"CAP_KILL"};
        bad_amb.permitted = {"CAP_KILL"};
        bad_amb.ambient = {"CAP_KILL"};
        EXPECT_THROW(catbox::validate_capability_sets(bad_amb), std::runtime_error);
    }
}

class SeccompTest : public TempDirFixture {};

TEST(SeccompBpfTest, DefaultProfileCompilationAndEvaluation) {
    const catbox::OciSeccomp def = catbox::default_seccomp_profile();
    EXPECT_NO_THROW(catbox::validate_seccomp_profile(def));
    const std::vector<catbox::SeccompFilterInstruction> def_prog = catbox::compile_seccomp_bpf(def);
    EXPECT_FALSE(def_prog.empty());
    EXPECT_LE(def_prog.size(), 4096U);

    const std::uint32_t native_arch = catbox::host_seccomp_audit_arch();
    const std::uint64_t zero_args[6] = {0, 0, 0, 0, 0, 0};

    const std::uint32_t foreign_arch = (native_arch == 0xC000003EU) ? 0x40000003U : 0xC000003EU;
    EXPECT_EQ(catbox::evaluate_seccomp_bpf(def_prog, 0, foreign_arch, zero_args), 0x80000000U);

#if defined(__x86_64__)
    const std::uint32_t x32_res = catbox::evaluate_seccomp_bpf(def_prog, 0x40000001, native_arch, zero_args);
    EXPECT_EQ(x32_res, 0x00050000U | 1U);

    catbox::OciSeccomp x32_prof = def;
    x32_prof.architectures = {"SCMP_ARCH_X86_64", "SCMP_ARCH_X32"};
    const auto x32_prog = catbox::compile_seccomp_bpf(x32_prof);
    EXPECT_EQ(catbox::evaluate_seccomp_bpf(x32_prog, 0x40000001, native_arch, zero_args), 0x00050000U | 1U);

    catbox::OciSeccomp log_prof;
    log_prof.default_action = "SCMP_ACT_LOG";
    const auto log_prog = catbox::compile_seccomp_bpf(log_prof);
    EXPECT_EQ(catbox::evaluate_seccomp_bpf(log_prog, 0x40000001, native_arch, zero_args), 0x00050000U | 1U);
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

    ASSERT_TRUE(nr_read.has_value());
    ASSERT_TRUE(nr_write.has_value());
    ASSERT_TRUE(nr_keyctl.has_value());
    ASSERT_TRUE(nr_mount.has_value());
    ASSERT_TRUE(nr_unshare.has_value());
    EXPECT_TRUE(nr_rt_sigsuspend.has_value());
    ASSERT_TRUE(nr_clone.has_value());

    EXPECT_EQ(catbox::evaluate_seccomp_bpf(def_prog, *nr_read, native_arch, zero_args), 0x7fff0000U);
    EXPECT_EQ(catbox::evaluate_seccomp_bpf(def_prog, *nr_write, native_arch, zero_args), 0x7fff0000U);
    EXPECT_EQ(catbox::evaluate_seccomp_bpf(def_prog, *nr_keyctl, native_arch, zero_args), 0x00050000U | 1U);
    EXPECT_EQ(catbox::evaluate_seccomp_bpf(def_prog, *nr_mount, native_arch, zero_args), 0x00050000U | 1U);
    EXPECT_EQ(catbox::evaluate_seccomp_bpf(def_prog, *nr_unshare, native_arch, zero_args), 0x00050000U | 1U);

    if (nr_io_uring_setup.has_value()) {
        EXPECT_EQ(
            catbox::evaluate_seccomp_bpf(def_prog, *nr_io_uring_setup, native_arch, zero_args),
            0x00050000U | 1U
        );
    }
    if (nr_vhangup.has_value()) {
        EXPECT_EQ(
            catbox::evaluate_seccomp_bpf(def_prog, *nr_vhangup, native_arch, zero_args),
            0x00050000U | 1U
        );
    }
    if (nr_clone3.has_value()) {
        EXPECT_EQ(
            catbox::evaluate_seccomp_bpf(def_prog, *nr_clone3, native_arch, zero_args),
            0x00050000U | static_cast<std::uint32_t>(ENOSYS)
        );
    }

    const std::uint64_t fork_args[6] = {static_cast<std::uint64_t>(SIGCHLD), 0ULL, 0ULL, 0ULL, 0ULL, 0ULL};
    const std::uint64_t thread_args[6] = {0x00000100ULL | 0x00010000ULL | 0x00000800ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL};
    const std::uint64_t newuser_args[6] = {0x10000000ULL | static_cast<std::uint64_t>(SIGCHLD), 0ULL, 0ULL, 0ULL, 0ULL, 0ULL};
    const std::uint64_t newns_args[6] = {0x00020000ULL | 0x40000000ULL | static_cast<std::uint64_t>(SIGCHLD), 0ULL, 0ULL, 0ULL, 0ULL, 0ULL};
    EXPECT_EQ(catbox::evaluate_seccomp_bpf(def_prog, *nr_clone, native_arch, fork_args), 0x7fff0000U);
    EXPECT_EQ(catbox::evaluate_seccomp_bpf(def_prog, *nr_clone, native_arch, thread_args), 0x7fff0000U);
    EXPECT_EQ(catbox::evaluate_seccomp_bpf(def_prog, *nr_clone, native_arch, newuser_args), 0x00050000U | 1U);
    EXPECT_EQ(catbox::evaluate_seccomp_bpf(def_prog, *nr_clone, native_arch, newns_args), 0x00050000U | 1U);
}

TEST(SeccompBpfTest, DuplicateSyscallRulesLastRuleWins) {
    const std::uint32_t native_arch = catbox::host_seccomp_audit_arch();
    const std::uint64_t zero_args[6] = {0, 0, 0, 0, 0, 0};
    const std::optional<int> nr_read = catbox::resolve_syscall_number("read");
    const std::optional<int> nr_write = catbox::resolve_syscall_number("write");
    ASSERT_TRUE(nr_read.has_value());
    ASSERT_TRUE(nr_write.has_value());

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
    EXPECT_EQ(catbox::evaluate_seccomp_bpf(dup_prog, *nr_read, native_arch, zero_args), 0x7fff0000U);
    EXPECT_EQ(catbox::evaluate_seccomp_bpf(dup_prog, *nr_write, native_arch, zero_args), 0x00050000U | 13U);
}

TEST(SeccompBpfTest, ArgumentComparisonOperators64Bit) {
    const std::uint32_t native_arch = catbox::host_seccomp_audit_arch();
    const std::optional<int> nr_write = catbox::resolve_syscall_number("write");
    ASSERT_TRUE(nr_write.has_value());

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
        EXPECT_EQ(catbox::evaluate_seccomp_bpf(prog, *nr_write, native_arch, a_match), 0x00050000U | 13U)
            << tc.op;
        EXPECT_EQ(catbox::evaluate_seccomp_bpf(prog, *nr_write, native_arch, a_miss), 0x7fff0000U)
            << tc.op;
    }
}

TEST(SeccompBpfTest, AllowlistProfileEvaluation) {
    const std::uint32_t native_arch = catbox::host_seccomp_audit_arch();
    const std::uint64_t zero_args[6] = {0, 0, 0, 0, 0, 0};
    const std::optional<int> nr_read = catbox::resolve_syscall_number("read");
    const std::optional<int> nr_mount = catbox::resolve_syscall_number("mount");
    ASSERT_TRUE(nr_read.has_value());
    ASSERT_TRUE(nr_mount.has_value());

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
    EXPECT_LE(prog.size(), 4096U);
    EXPECT_EQ(catbox::evaluate_seccomp_bpf(prog, *nr_read, native_arch, zero_args), 0x7fff0000U);
    EXPECT_EQ(catbox::evaluate_seccomp_bpf(prog, *nr_mount, native_arch, zero_args), 0x00050000U | 1U);
}

TEST(SeccompBpfTest, WrappedProfileActionsAndForeignArchRejection) {
    const std::uint32_t native_arch = catbox::host_seccomp_audit_arch();
    const std::uint64_t zero_args[6] = {0, 0, 0, 0, 0, 0};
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
    const auto nr_read = catbox::resolve_syscall_number("read");
    const auto nr_write = catbox::resolve_syscall_number("write");
    const auto nr_close = catbox::resolve_syscall_number("close");
    const auto nr_getpid = catbox::resolve_syscall_number("getpid");
    const auto nr_getuid = catbox::resolve_syscall_number("getuid");
    ASSERT_TRUE(nr_read.has_value());
    ASSERT_TRUE(nr_write.has_value());
    ASSERT_TRUE(nr_close.has_value());
    ASSERT_TRUE(nr_getpid.has_value());
    ASSERT_TRUE(nr_getuid.has_value());

    EXPECT_EQ(catbox::evaluate_seccomp_bpf(wprog, *nr_read, native_arch, zero_args), 0x80000000U);
    EXPECT_EQ(catbox::evaluate_seccomp_bpf(wprog, *nr_write, native_arch, zero_args), 0x00000000U);
    EXPECT_EQ(catbox::evaluate_seccomp_bpf(wprog, *nr_close, native_arch, zero_args), 0x00030000U);
    EXPECT_EQ(catbox::evaluate_seccomp_bpf(wprog, *nr_getpid, native_arch, zero_args), 0x7ffc0000U);
    EXPECT_EQ(catbox::evaluate_seccomp_bpf(wprog, *nr_getuid, native_arch, zero_args), 0x7ff00000U | 5000U);

    catbox::OciSeccomp foreign_only;
    foreign_only.default_action = "SCMP_ACT_ALLOW";
    foreign_only.architectures = {"SCMP_ARCH_S390X"};
    EXPECT_THROW((void)catbox::compile_seccomp_bpf(foreign_only), std::runtime_error);
}

TEST_F(SeccompTest, OversizedProfileFileRejected) {
    const std::filesystem::path huge_sec = temp_dir() / "huge_seccomp.json";
    {
        std::ofstream out(huge_sec, std::ios::binary);
        const std::string chunk(65536U, ' ');
        for (std::size_t i = 0; i < 65U; ++i) {
            out.write(chunk.data(), static_cast<std::streamsize>(chunk.size()));
        }
    }
    EXPECT_THROW((void)catbox::load_seccomp_profile_file(huge_sec), std::runtime_error);
}

TEST(SeccompBpfTest, ApplyDefaultSeccompSyscall) {
    expect_child_succeeds([]() {
        catbox::apply_no_new_privileges(false);
        catbox::apply_seccomp_profile(catbox::default_seccomp_profile(), false);
        errno = 0;
#ifdef SYS_keyctl
        const long rc = ::syscall(SYS_keyctl, 0L, 0L, 0L, 0L, 0L);
        return rc < 0 && errno == EPERM && ::getpid() > 0;
#else
        return ::getpid() > 0;
#endif
    });
}

}
