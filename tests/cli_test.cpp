#include "cgroup.hpp"
#include "cli.hpp"
#include "oci.hpp"
#include "test_helpers.hpp"

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <optional>
#include <string>
#include <string_view>
#include <sys/resource.h>
#include <vector>

namespace {

using catbox_test::CerrCapture;
using catbox_test::TempDirFixture;
using catbox_test::to_string_views;

TEST(CliValidationTest, HostnameValidation) {
    EXPECT_TRUE(catbox::is_valid_hostname("catbox"));
    EXPECT_TRUE(catbox::is_valid_hostname("my-box-01"));
    EXPECT_TRUE(catbox::is_valid_hostname("a"));
    EXPECT_TRUE(catbox::is_valid_hostname("node1.local"));
    EXPECT_TRUE(catbox::is_valid_hostname(std::string(std::size_t{64}, 'a')));

    EXPECT_FALSE(catbox::is_valid_hostname(""));
    EXPECT_FALSE(catbox::is_valid_hostname(std::string(std::size_t{65}, 'a')));
    EXPECT_FALSE(catbox::is_valid_hostname("-leading"));
    EXPECT_FALSE(catbox::is_valid_hostname("trailing-"));
    EXPECT_FALSE(catbox::is_valid_hostname(".leading"));
    EXPECT_FALSE(catbox::is_valid_hostname("trailing."));
    EXPECT_FALSE(catbox::is_valid_hostname("double..dot"));
    EXPECT_FALSE(catbox::is_valid_hostname("a.-b"));
    EXPECT_FALSE(catbox::is_valid_hostname("a-.b"));
    EXPECT_FALSE(catbox::is_valid_hostname("bad_name"));
    EXPECT_FALSE(catbox::is_valid_hostname("bad name"));
    EXPECT_FALSE(catbox::is_valid_hostname("bad/name"));
}

TEST(CliValidationTest, ContainerIdValidation) {
    EXPECT_TRUE(catbox::is_valid_container_id("cg-1"));
    EXPECT_TRUE(catbox::is_valid_container_id("box_01.test"));
    EXPECT_TRUE(catbox::is_valid_container_id("a"));
    EXPECT_TRUE(catbox::is_valid_container_id(std::string(std::size_t{64}, 'a')));

    EXPECT_FALSE(catbox::is_valid_container_id(""));
    EXPECT_FALSE(catbox::is_valid_container_id(std::string(std::size_t{65}, 'a')));
    EXPECT_FALSE(catbox::is_valid_container_id(".bad"));
    EXPECT_FALSE(catbox::is_valid_container_id("-bad"));
    EXPECT_FALSE(catbox::is_valid_container_id("a..b"));
    EXPECT_FALSE(catbox::is_valid_container_id("a/b"));
    EXPECT_FALSE(catbox::is_valid_container_id("bad id"));
}

TEST(CliValidationTest, MemoryLimitParsing) {
    EXPECT_EQ(catbox::parse_memory_limit("4096"), std::uint64_t{4096});
    EXPECT_EQ(catbox::parse_memory_limit("8192B"), std::uint64_t{8192});
    EXPECT_EQ(catbox::parse_memory_limit("64K"), std::uint64_t{64} * 1024U);
    EXPECT_EQ(catbox::parse_memory_limit("64kb"), std::uint64_t{64} * 1024U);
    EXPECT_EQ(catbox::parse_memory_limit("64KiB"), std::uint64_t{64} * 1024U);
    EXPECT_EQ(catbox::parse_memory_limit("128M"), std::uint64_t{128} * 1024U * 1024U);
    EXPECT_EQ(catbox::parse_memory_limit("128m"), std::uint64_t{128} * 1024U * 1024U);
    EXPECT_EQ(catbox::parse_memory_limit("1G"), std::uint64_t{1024} * 1024U * 1024U);

    EXPECT_FALSE(catbox::parse_memory_limit("").has_value());
    EXPECT_FALSE(catbox::parse_memory_limit("0").has_value());
    EXPECT_FALSE(catbox::parse_memory_limit("0M").has_value());
    EXPECT_FALSE(catbox::parse_memory_limit("4095").has_value());
    EXPECT_FALSE(catbox::parse_memory_limit("-64M").has_value());
    EXPECT_FALSE(catbox::parse_memory_limit("64X").has_value());
    EXPECT_FALSE(catbox::parse_memory_limit("64MBB").has_value());
    EXPECT_FALSE(catbox::parse_memory_limit("abc").has_value());
    EXPECT_FALSE(catbox::parse_memory_limit("99999999999999999999999G").has_value());
    EXPECT_FALSE(catbox::parse_memory_limit("18446744073709551616").has_value());
}

TEST(CliValidationTest, CpuLimitParsing) {
    struct ValidCpuCase {
        const char* input;
        std::uint64_t quota_us;
        std::uint64_t period_us;
    };
    const ValidCpuCase valid_cases[] = {
        {"0.01", 1000U, 100000U},
        {"0.25", 25000U, 100000U},
        {"0.5", 50000U, 100000U},
        {"0.500000", 50000U, 100000U},
        {"1", 100000U, 100000U},
        {"1.0", 100000U, 100000U},
        {"2.5", 250000U, 100000U},
    };
    for (const ValidCpuCase& tc : valid_cases) {
        const std::optional<catbox::CpuLimit> res = catbox::parse_cpu_limit(tc.input);
        ASSERT_TRUE(res.has_value()) << tc.input;
        EXPECT_EQ(res->quota_us, tc.quota_us) << tc.input;
        EXPECT_EQ(res->period_us, tc.period_us) << tc.input;
    }

    const char* invalid_cases[] = {
        "", "0", "0.0", "0.009", "-0.5", "+1", ".5", "1.",
        "1.2.3", "0.123456", "abc", "9999999"
    };
    for (const char* input : invalid_cases) {
        EXPECT_FALSE(catbox::parse_cpu_limit(input).has_value()) << input;
    }
}

TEST(CliValidationTest, PidsLimitParsing) {
    EXPECT_EQ(catbox::parse_pids_limit("1"), std::uint64_t{1});
    EXPECT_EQ(catbox::parse_pids_limit("64"), std::uint64_t{64});
    EXPECT_EQ(catbox::parse_pids_limit("4194304"), std::uint64_t{4194304});

    EXPECT_FALSE(catbox::parse_pids_limit("").has_value());
    EXPECT_FALSE(catbox::parse_pids_limit("0").has_value());
    EXPECT_FALSE(catbox::parse_pids_limit("-1").has_value());
    EXPECT_FALSE(catbox::parse_pids_limit("+10").has_value());
    EXPECT_FALSE(catbox::parse_pids_limit("10a").has_value());
    EXPECT_FALSE(catbox::parse_pids_limit("4194305").has_value());
    EXPECT_FALSE(catbox::parse_pids_limit("99999999999999999999").has_value());
}

TEST(CliValidationTest, UserSpecParsingAndCliFlags) {
    {
        const std::optional<catbox::UserSpec> u = catbox::parse_user_spec("0");
        ASSERT_TRUE(u.has_value());
        EXPECT_EQ(u->uid, 0U);
        EXPECT_EQ(u->gid, 0U);
    }
    {
        const std::optional<catbox::UserSpec> u = catbox::parse_user_spec("1000");
        ASSERT_TRUE(u.has_value());
        EXPECT_EQ(u->uid, 1000U);
        EXPECT_EQ(u->gid, 1000U);
    }
    {
        const std::optional<catbox::UserSpec> u = catbox::parse_user_spec("1000:2000");
        ASSERT_TRUE(u.has_value());
        EXPECT_EQ(u->uid, 1000U);
        EXPECT_EQ(u->gid, 2000U);
    }
    {
        const std::optional<catbox::UserSpec> u = catbox::parse_user_spec("4294967295:4294967294");
        ASSERT_TRUE(u.has_value());
        EXPECT_EQ(u->uid, 4294967295U);
        EXPECT_EQ(u->gid, 4294967294U);
    }

    EXPECT_FALSE(catbox::parse_user_spec("").has_value());
    EXPECT_FALSE(catbox::parse_user_spec(":1000").has_value());
    EXPECT_FALSE(catbox::parse_user_spec("1000:").has_value());
    EXPECT_FALSE(catbox::parse_user_spec("1000:2000:3000").has_value());
    EXPECT_FALSE(catbox::parse_user_spec("-1").has_value());
    EXPECT_FALSE(catbox::parse_user_spec("root").has_value());
    EXPECT_FALSE(catbox::parse_user_spec("4294967296").has_value());
    EXPECT_FALSE(catbox::parse_user_spec("1:4294967296").has_value());

    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--rootfs", "/tmp/r", "--user", "1000:2000", "/bin/id"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.config.has_value());
        EXPECT_EQ(res.config->uid, 1000U);
        EXPECT_EQ(res.config->gid, 2000U);
    }
    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--rootfs", "/tmp/r", "-u", "1500", "/bin/id"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.config.has_value());
        EXPECT_EQ(res.config->uid, 1500U);
        EXPECT_EQ(res.config->gid, 1500U);
    }
    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--rootfs", "/tmp/r", "--user=500:600", "/bin/id"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.config.has_value());
        EXPECT_EQ(res.config->uid, 500U);
        EXPECT_EQ(res.config->gid, 600U);
    }
}

TEST(CliValidationTest, NetworkModeParsing) {
    EXPECT_EQ(catbox::parse_network_mode("none"), catbox::NetworkMode::None);
    EXPECT_EQ(catbox::parse_network_mode("NONE"), catbox::NetworkMode::None);
    EXPECT_EQ(catbox::parse_network_mode("host"), catbox::NetworkMode::Host);
    EXPECT_EQ(catbox::parse_network_mode("Host"), catbox::NetworkMode::Host);
    EXPECT_FALSE(catbox::parse_network_mode("").has_value());
    EXPECT_FALSE(catbox::parse_network_mode("bridge").has_value());
}

TEST(CliValidationTest, RlimitSpecParsing) {
    {
        const auto rl = catbox::parse_rlimit_spec("nofile=1024");
        ASSERT_TRUE(rl.has_value());
        EXPECT_EQ(rl->type, "RLIMIT_NOFILE");
        EXPECT_EQ(rl->soft, std::uint64_t{1024});
        EXPECT_EQ(rl->hard, std::uint64_t{1024});
    }
    {
        const auto rl = catbox::parse_rlimit_spec("RLIMIT_NOFILE=512:2048");
        ASSERT_TRUE(rl.has_value());
        EXPECT_EQ(rl->type, "RLIMIT_NOFILE");
        EXPECT_EQ(rl->soft, std::uint64_t{512});
        EXPECT_EQ(rl->hard, std::uint64_t{2048});
    }
    {
        const auto rl = catbox::parse_rlimit_spec("core=0");
        ASSERT_TRUE(rl.has_value());
        EXPECT_EQ(rl->type, "RLIMIT_CORE");
        EXPECT_EQ(rl->soft, std::uint64_t{0});
        EXPECT_EQ(rl->hard, std::uint64_t{0});
    }
    {
        const auto rl = catbox::parse_rlimit_spec("memlock=unlimited");
        ASSERT_TRUE(rl.has_value());
        EXPECT_EQ(rl->type, "RLIMIT_MEMLOCK");
        EXPECT_EQ(rl->soft, static_cast<std::uint64_t>(RLIM_INFINITY));
        EXPECT_EQ(rl->hard, static_cast<std::uint64_t>(RLIM_INFINITY));
    }

    EXPECT_FALSE(catbox::parse_rlimit_spec("").has_value());
    EXPECT_FALSE(catbox::parse_rlimit_spec("nofile").has_value());
    EXPECT_FALSE(catbox::parse_rlimit_spec("nofile=").has_value());
    EXPECT_FALSE(catbox::parse_rlimit_spec("=1024").has_value());
    EXPECT_FALSE(catbox::parse_rlimit_spec("unknown=10").has_value());
    EXPECT_FALSE(catbox::parse_rlimit_spec("nofile=2048:1024").has_value());
    EXPECT_FALSE(catbox::parse_rlimit_spec("nofile=1:2:3").has_value());
    EXPECT_FALSE(catbox::parse_rlimit_spec("nofile=abc").has_value());
}

TEST(CliParsingTest, ValidRunArgsAndFlags) {
    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--rootfs", "/tmp/rootfs", "/bin/sh", "-c", "echo ok"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.config.has_value());
        EXPECT_EQ(res.config->rootfs_path, "/tmp/rootfs");
        EXPECT_EQ(res.config->hostname, "catbox");
        EXPECT_TRUE(res.config->container_id.empty());
        EXPECT_FALSE(res.config->memory_limit_bytes.has_value());
        EXPECT_FALSE(res.config->cpu_limit.has_value());
        EXPECT_FALSE(res.config->pids_limit.has_value());
        EXPECT_FALSE(res.config->verbose);
        EXPECT_FALSE(res.config->new_session);
        EXPECT_EQ(res.config->command, (std::vector<std::string>{"/bin/sh", "-c", "echo ok"}));
    }

    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--rootfs=/var/rootfs", "--hostname=box-1", "--id=cg_box.1",
            "--memory=128MiB", "--cpu=0.5", "--pids=64", "--verbose", "--new-session", "/bin/true"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.config.has_value());
        EXPECT_EQ(res.config->rootfs_path, "/var/rootfs");
        EXPECT_EQ(res.config->hostname, "box-1");
        EXPECT_EQ(res.config->container_id, "cg_box.1");
        EXPECT_EQ(res.config->memory_limit_bytes, std::uint64_t{128} * 1024U * 1024U);
        ASSERT_TRUE(res.config->cpu_limit.has_value());
        EXPECT_EQ(res.config->cpu_limit->quota_us, std::uint64_t{50000});
        EXPECT_EQ(res.config->cpu_limit->period_us, std::uint64_t{100000});
        EXPECT_EQ(res.config->pids_limit, std::uint64_t{64});
        EXPECT_TRUE(res.config->verbose);
        EXPECT_TRUE(res.config->new_session);
        EXPECT_EQ(res.config->command, (std::vector<std::string>{"/bin/true"}));
    }

    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--rootfs", "/tmp/rootfs", "--id", "my-cg", "--memory", "64M",
            "--cpu", "1.5", "--pids", "128", "--", "--verbose", "-c"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.config.has_value());
        EXPECT_EQ(res.config->container_id, "my-cg");
        EXPECT_EQ(res.config->memory_limit_bytes, std::uint64_t{64} * 1024U * 1024U);
        ASSERT_TRUE(res.config->cpu_limit.has_value());
        EXPECT_EQ(res.config->cpu_limit->quota_us, std::uint64_t{150000});
        EXPECT_EQ(res.config->cpu_limit->period_us, std::uint64_t{100000});
        EXPECT_EQ(res.config->pids_limit, std::uint64_t{128});
        EXPECT_FALSE(res.config->verbose);
        EXPECT_EQ(res.config->command, (std::vector<std::string>{"--verbose", "-c"}));
    }

    {
        const std::vector<std::string_view> args{"catbox", "run", "--help"};
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::HelpRequested);
        EXPECT_FALSE(res.config.has_value());
    }

    {
        const std::vector<std::string_view> args{"catbox", "run", "--rootfs", "/tmp/r", "-h"};
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::HelpRequested);
        EXPECT_FALSE(res.config.has_value());
    }
}

TEST(CliParsingTest, SpecCliValidArgs) {
    {
        const std::vector<std::string_view> args{"catbox", "spec"};
        const catbox::SpecParseResult res = catbox::parse_spec_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.options.has_value());
        EXPECT_EQ(res.options->output_path, std::filesystem::path("config.json"));
        EXPECT_EQ(res.options->rootfs_path, "rootfs");
        EXPECT_EQ(res.options->hostname, "catbox");
        EXPECT_FALSE(res.options->force);
    }

    {
        const std::vector<std::string_view> args{
            "catbox", "spec", "--bundle", "/tmp/b1", "--rootfs", "/srv/root",
            "--hostname", "app-01", "--force"
        };
        const catbox::SpecParseResult res = catbox::parse_spec_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.options.has_value());
        EXPECT_EQ(res.options->output_path, std::filesystem::path("/tmp/b1") / "config.json");
        EXPECT_EQ(res.options->rootfs_path, "/srv/root");
        EXPECT_EQ(res.options->hostname, "app-01");
        EXPECT_TRUE(res.options->force);
    }

    {
        const std::vector<std::string_view> args{"catbox", "spec", "-b", "/tmp/b2", "-f"};
        const catbox::SpecParseResult res = catbox::parse_spec_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.options.has_value());
        EXPECT_EQ(res.options->output_path, std::filesystem::path("/tmp/b2") / "config.json");
        EXPECT_TRUE(res.options->force);
    }

    {
        const std::vector<std::string_view> args{
            "catbox", "spec", "--bundle=/tmp/b3", "--rootfs=/r3", "--hostname=box3"
        };
        const catbox::SpecParseResult res = catbox::parse_spec_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.options.has_value());
        EXPECT_EQ(res.options->output_path, std::filesystem::path("/tmp/b3") / "config.json");
        EXPECT_EQ(res.options->rootfs_path, "/r3");
        EXPECT_EQ(res.options->hostname, "box3");
        EXPECT_FALSE(res.options->force);
    }

    {
        const std::vector<std::string_view> args{"catbox", "spec", "--output", "/tmp/custom.json"};
        const catbox::SpecParseResult res = catbox::parse_spec_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.options.has_value());
        EXPECT_EQ(res.options->output_path, std::filesystem::path("/tmp/custom.json"));
    }

    {
        const std::vector<std::string_view> args{"catbox", "spec", "-o", "/tmp/custom2.json"};
        const catbox::SpecParseResult res = catbox::parse_spec_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.options.has_value());
        EXPECT_EQ(res.options->output_path, std::filesystem::path("/tmp/custom2.json"));
    }

    {
        const std::vector<std::string_view> args{"catbox", "spec", "--output=/tmp/custom3.json"};
        const catbox::SpecParseResult res = catbox::parse_spec_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.options.has_value());
        EXPECT_EQ(res.options->output_path, std::filesystem::path("/tmp/custom3.json"));
    }

    {
        const std::vector<std::string_view> args{"catbox", "spec", "--help"};
        const catbox::SpecParseResult res = catbox::parse_spec_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::HelpRequested);
        EXPECT_FALSE(res.options.has_value());
    }

    {
        const std::vector<std::string_view> args{"catbox", "spec", "--bundle", "/tmp/b", "-h"};
        const catbox::SpecParseResult res = catbox::parse_spec_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::HelpRequested);
        EXPECT_FALSE(res.options.has_value());
    }
}

class InvalidRunCliParamTest : public ::testing::TestWithParam<std::vector<std::string>> {};

TEST_P(InvalidRunCliParamTest, RejectsInvalidArgumentsWithDiagnostic) {
    const std::vector<std::string_view> args = to_string_views(GetParam());
    CerrCapture capture;
    const catbox::ParseResult res = catbox::parse_run_args(args);
    EXPECT_EQ(res.status, catbox::ParseStatus::Error);
    EXPECT_FALSE(res.config.has_value());
    EXPECT_FALSE(capture.str().empty());
}

INSTANTIATE_TEST_SUITE_P(
    CliRunErrors,
    InvalidRunCliParamTest,
    ::testing::Values(
        std::vector<std::string>{"catbox", "run", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--rootfs"},
        std::vector<std::string>{"catbox", "run", "--rootfs=", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--hostname"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--hostname", "", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--hostname=-bad", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--id"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--id=", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--id=.bad", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--memory"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--memory=", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--memory", "0", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--memory", "100", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--memory", "12X", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--cpu"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--cpu=", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--cpu", "0", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--cpu", "0.001", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--cpu", "-1", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--cpu", "abc", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--pids"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--pids=", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--pids", "0", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--pids", "-5", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--pids", "abc", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--unknown-flag", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--user"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "-u"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--user=", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--user", "bad:user", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--", ""},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--cap-drop", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--cap-drop"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--cap-drop=", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--cap-drop", "UNKNOWN_CAP", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--cap-add", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--cap-add"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--cap-add=", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--rootfs", "/tmp/r", "--cap-add", "BAD_CAP", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--net", "--rootfs", "/tmp/r", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--net=", "--rootfs", "/tmp/r", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--net", "bridge", "--rootfs", "/tmp/r", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--shm-size", "0", "--rootfs", "/tmp/r", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--shm-size", "100", "--rootfs", "/tmp/r", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--mask-path", "relative", "--rootfs", "/tmp/r", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--mask-path", "/a/../b", "--rootfs", "/tmp/r", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--mask-path", "/", "--rootfs", "/tmp/r", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--mask-path", "//", "--rootfs", "/tmp/r", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--mask-path", "/.", "--rootfs", "/tmp/r", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--mask-path", "/./", "--rootfs", "/tmp/r", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--readonly-path", "relative", "--rootfs", "/tmp/r", "/bin/sh"},
        std::vector<std::string>{"catbox", "run", "--readonly-path", "/a/../b", "--rootfs", "/tmp/r", "/bin/sh"}
    )
);

class InvalidSpecCliParamTest : public ::testing::TestWithParam<std::vector<std::string>> {};

TEST_P(InvalidSpecCliParamTest, RejectsInvalidSpecArgumentsWithDiagnostic) {
    const std::vector<std::string_view> args = to_string_views(GetParam());
    CerrCapture capture;
    const catbox::SpecParseResult res = catbox::parse_spec_args(args);
    EXPECT_EQ(res.status, catbox::ParseStatus::Error);
    EXPECT_FALSE(res.options.has_value());
    EXPECT_FALSE(capture.str().empty());
}

INSTANTIATE_TEST_SUITE_P(
    CliSpecErrors,
    InvalidSpecCliParamTest,
    ::testing::Values(
        std::vector<std::string>{"catbox", "spec", "--bundle"},
        std::vector<std::string>{"catbox", "spec", "-b"},
        std::vector<std::string>{"catbox", "spec", "--output"},
        std::vector<std::string>{"catbox", "spec", "-o"},
        std::vector<std::string>{"catbox", "spec", "--rootfs"},
        std::vector<std::string>{"catbox", "spec", "--hostname"},
        std::vector<std::string>{"catbox", "spec", "--bundle="},
        std::vector<std::string>{"catbox", "spec", "--bundle", ""},
        std::vector<std::string>{"catbox", "spec", "--output="},
        std::vector<std::string>{"catbox", "spec", "--output", ""},
        std::vector<std::string>{"catbox", "spec", "--rootfs="},
        std::vector<std::string>{"catbox", "spec", "--hostname="},
        std::vector<std::string>{"catbox", "spec", "--hostname=-bad"},
        std::vector<std::string>{"catbox", "spec", "--hostname=a..b"},
        std::vector<std::string>{"catbox", "spec", "--bundle", "/tmp/b", "--output", "/tmp/c.json"},
        std::vector<std::string>{"catbox", "spec", "-b", "/tmp/b", "-o", "/tmp/c.json"},
        std::vector<std::string>{"catbox", "spec", "--unknown"},
        std::vector<std::string>{"catbox", "spec", "-x"},
        std::vector<std::string>{"catbox", "spec", "--"},
        std::vector<std::string>{"catbox", "spec", "extra"}
    )
);

class CliRunBundleTest : public TempDirFixture {};

TEST_F(CliRunBundleTest, BundleParsingAndOverrides) {
    const std::filesystem::path bundle_dir = make_subdir("bundle");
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
        EXPECT_EQ(parsed.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(parsed.config.has_value());
        EXPECT_EQ(std::filesystem::path(parsed.config->rootfs_path), (bundle_dir / "rootfs").lexically_normal());
        EXPECT_EQ(parsed.config->hostname, "bundle-box");
        EXPECT_EQ(parsed.config->container_id, "bundle-id");
        EXPECT_TRUE(parsed.config->readonly_rootfs);
        EXPECT_EQ(parsed.config->working_dir, "/tmp");
        EXPECT_EQ(parsed.config->env, (std::vector<std::string>{"PATH=/bin", "APP=ok"}));
        EXPECT_EQ(parsed.config->command, (std::vector<std::string>{"/bin/sh", "-c", "pwd"}));
        EXPECT_EQ(parsed.config->memory_limit_bytes, std::uint64_t{33554432});
        ASSERT_TRUE(parsed.config->cpu_limit.has_value());
        EXPECT_EQ(parsed.config->cpu_limit->quota_us, std::uint64_t{25000});
        EXPECT_EQ(parsed.config->pids_limit, std::uint64_t{16});
    }

    {
        const std::vector<std::string_view> args{"catbox", "run", "-b", bundle_str};
        const catbox::ParseResult parsed = catbox::parse_run_args(args);
        EXPECT_EQ(parsed.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(parsed.config.has_value());
        EXPECT_EQ(parsed.config->hostname, "bundle-box");
    }

    {
        const std::vector<std::string_view> args{"catbox", "run", bundle_eq};
        const catbox::ParseResult parsed = catbox::parse_run_args(args);
        EXPECT_EQ(parsed.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(parsed.config.has_value());
        EXPECT_EQ(parsed.config->container_id, "bundle-id");
    }

    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--bundle", bundle_str, "--hostname", "override-box",
            "--id", "override-id", "--user", "1001:2002", "--memory", "64M", "--cpu", "0.5", "--pids", "64",
            "--verbose", "--new-session", "--", "/bin/echo", "hi"
        };
        const catbox::ParseResult parsed = catbox::parse_run_args(args);
        EXPECT_EQ(parsed.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(parsed.config.has_value());
        EXPECT_EQ(std::filesystem::path(parsed.config->rootfs_path), (bundle_dir / "rootfs").lexically_normal());
        EXPECT_EQ(parsed.config->env, (std::vector<std::string>{"PATH=/bin", "APP=ok"}));
        EXPECT_EQ(parsed.config->working_dir, "/tmp");
        EXPECT_EQ(parsed.config->uid, 1001U);
        EXPECT_EQ(parsed.config->gid, 2002U);
        EXPECT_TRUE(parsed.config->readonly_rootfs);
        EXPECT_EQ(parsed.config->hostname, "override-box");
        EXPECT_EQ(parsed.config->container_id, "override-id");
        EXPECT_EQ(parsed.config->memory_limit_bytes, std::uint64_t{64} * 1024U * 1024U);
        ASSERT_TRUE(parsed.config->cpu_limit.has_value());
        EXPECT_EQ(parsed.config->cpu_limit->quota_us, std::uint64_t{50000});
        EXPECT_EQ(parsed.config->pids_limit, std::uint64_t{64});
        EXPECT_TRUE(parsed.config->verbose);
        EXPECT_TRUE(parsed.config->new_session);
        EXPECT_EQ(parsed.config->command, (std::vector<std::string>{"/bin/echo", "hi"}));
    }

    {
        const std::vector<std::string_view> args{"catbox", "run", "--bundle", "/nonexistent", "--help"};
        const catbox::ParseResult parsed = catbox::parse_run_args(args);
        EXPECT_EQ(parsed.status, catbox::ParseStatus::HelpRequested);
        EXPECT_FALSE(parsed.config.has_value());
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
        EXPECT_EQ(parsed.status, catbox::ParseStatus::Error);
        EXPECT_FALSE(parsed.config.has_value());
        EXPECT_FALSE(capture.str().empty());
    }
}

TEST_F(CliRunBundleTest, CapabilitiesFlagsAndBundleOverride) {
    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--rootfs", "/tmp/r",
            "--cap-drop", "ALL", "--cap-add", "NET_BIND_SERVICE", "--cap-add=cap_kill",
            "/bin/sh"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.config.has_value());
        ASSERT_TRUE(res.config->capabilities.has_value());
        const std::vector<std::string> expected{"CAP_NET_BIND_SERVICE", "CAP_KILL"};
        EXPECT_EQ(res.config->capabilities->bounding, expected);
        EXPECT_EQ(res.config->capabilities->effective, expected);
        EXPECT_EQ(res.config->capabilities->permitted, expected);
    }

    const std::filesystem::path bundle_dir = make_subdir("cap_bundle");
    catbox::save_oci_spec_file(bundle_dir / "config.json", catbox::default_oci_spec(), true);
    const std::string bundle_str = bundle_dir.string();
    const std::vector<std::string_view> args{
        "catbox", "run", "--bundle", bundle_str, "--cap-drop", "NET_BIND_SERVICE"
    };
    const catbox::ParseResult res = catbox::parse_run_args(args);
    EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
    ASSERT_TRUE(res.config.has_value());
    ASSERT_TRUE(res.config->capabilities.has_value());
    const std::vector<std::string> expected{"CAP_AUDIT_WRITE", "CAP_KILL"};
    EXPECT_EQ(res.config->capabilities->bounding, expected);
    EXPECT_EQ(res.config->capabilities->effective, expected);
    EXPECT_EQ(res.config->capabilities->permitted, expected);
}

TEST_F(CliRunBundleTest, NoNewPrivilegesFlagsAndBundleOverride) {
    const catbox::ContainerConfig default_cfg;
    EXPECT_TRUE(default_cfg.no_new_privileges);

    {
        const std::vector<std::string_view> args{"catbox", "run", "--rootfs", "/tmp/r", "/bin/sh"};
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.config.has_value());
        EXPECT_TRUE(res.config->no_new_privileges);
    }
    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--rootfs", "/tmp/r", "--no-new-privileges", "/bin/sh"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.config.has_value());
        EXPECT_TRUE(res.config->no_new_privileges);
    }
    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--rootfs", "/tmp/r", "--allow-new-privileges", "/bin/sh"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.config.has_value());
        EXPECT_FALSE(res.config->no_new_privileges);
    }
    {
        CerrCapture capture;
        const std::vector<std::string_view> args{
            "catbox", "run", "--rootfs", "/tmp/r",
            "--no-new-privileges", "--allow-new-privileges", "/bin/sh"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Error);
        EXPECT_FALSE(res.config.has_value());
        EXPECT_FALSE(capture.str().empty());
    }

    const std::filesystem::path bundle_dir = make_subdir("nnp_bundle");
    const std::string bundle_str = bundle_dir.string();
    catbox::OciSpec spec = catbox::default_oci_spec();
    spec.process.no_new_privileges = true;
    catbox::save_oci_spec_file(bundle_dir / "config.json", spec, true);

    {
        const std::vector<std::string_view> args{"catbox", "run", "--bundle", bundle_str};
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.config.has_value());
        EXPECT_TRUE(res.config->no_new_privileges);
    }
    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--bundle", bundle_str, "--allow-new-privileges"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.config.has_value());
        EXPECT_FALSE(res.config->no_new_privileges);
    }

    spec.process.no_new_privileges = false;
    catbox::save_oci_spec_file(bundle_dir / "config.json", spec, true);

    {
        const std::vector<std::string_view> args{"catbox", "run", "--bundle", bundle_str};
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.config.has_value());
        EXPECT_FALSE(res.config->no_new_privileges);
    }
    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--bundle", bundle_str, "--no-new-privileges"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.config.has_value());
        EXPECT_TRUE(res.config->no_new_privileges);
    }
    {
        CerrCapture capture;
        const std::vector<std::string_view> args{
            "catbox", "run", "--bundle", bundle_str,
            "--no-new-privileges", "--allow-new-privileges"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Error);
        EXPECT_FALSE(res.config.has_value());
        EXPECT_FALSE(capture.str().empty());
    }
}

TEST_F(CliRunBundleTest, StatsFlagsAndBundleOverride) {
    const catbox::ContainerConfig default_cfg;
    EXPECT_EQ(default_cfg.stats_mode, catbox::StatsOutputMode::None);

    {
        const std::vector<std::string_view> args{"catbox", "run", "--rootfs", "/tmp/r", "/bin/sh"};
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.config.has_value());
        EXPECT_EQ(res.config->stats_mode, catbox::StatsOutputMode::None);
    }
    {
        const std::vector<std::string_view> args{"catbox", "run", "--stats", "--rootfs", "/tmp/r", "/bin/sh"};
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.config.has_value());
        EXPECT_EQ(res.config->stats_mode, catbox::StatsOutputMode::Text);
    }
    {
        const std::vector<std::string_view> args{"catbox", "run", "--stats-json", "--rootfs", "/tmp/r", "/bin/sh"};
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.config.has_value());
        EXPECT_EQ(res.config->stats_mode, catbox::StatsOutputMode::Json);
    }
    {
        CerrCapture capture;
        const std::vector<std::string_view> args{
            "catbox", "run", "--stats", "--stats-json", "--rootfs", "/tmp/r", "/bin/sh"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Error);
        EXPECT_FALSE(res.config.has_value());
        EXPECT_FALSE(capture.str().empty());
    }

    const std::filesystem::path bundle_dir = make_subdir("stats_bundle");
    const std::string bundle_str = bundle_dir.string();
    catbox::save_oci_spec_file(bundle_dir / "config.json", catbox::default_oci_spec(), true);

    {
        const std::vector<std::string_view> args{"catbox", "run", "--bundle", bundle_str, "--stats"};
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.config.has_value());
        EXPECT_EQ(res.config->stats_mode, catbox::StatsOutputMode::Text);
    }
    {
        const std::vector<std::string_view> args{"catbox", "run", "--bundle", bundle_str, "--stats-json"};
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.config.has_value());
        EXPECT_EQ(res.config->stats_mode, catbox::StatsOutputMode::Json);
    }
    {
        CerrCapture capture;
        const std::vector<std::string_view> args{
            "catbox", "run", "--bundle", bundle_str, "--stats", "--stats-json"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Error);
        EXPECT_FALSE(res.config.has_value());
        EXPECT_FALSE(capture.str().empty());
    }
}

TEST_F(CliRunBundleTest, NetworkFlagsAndBundleOverride) {
    {
        const std::vector<std::string_view> args{"catbox", "run", "--rootfs", "/tmp/r", "/bin/sh"};
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.config.has_value());
        EXPECT_EQ(res.config->network_mode, catbox::NetworkMode::Host);
    }
    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--net", "none", "--rootfs", "/tmp/r", "/bin/sh"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.config.has_value());
        EXPECT_EQ(res.config->network_mode, catbox::NetworkMode::None);
    }
    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--net=host", "--rootfs", "/tmp/r", "/bin/sh"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.config.has_value());
        EXPECT_EQ(res.config->network_mode, catbox::NetworkMode::Host);
    }

    const std::filesystem::path bundle_dir = make_subdir("net_bundle");
    const std::string bundle_str = bundle_dir.string();
    catbox::save_oci_spec_file(bundle_dir / "config.json", catbox::default_oci_spec(), true);
    {
        const std::vector<std::string_view> args{"catbox", "run", "--bundle", bundle_str};
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.config.has_value());
        EXPECT_EQ(res.config->network_mode, catbox::NetworkMode::None);
    }
    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--bundle", bundle_str, "--net", "host"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.config.has_value());
        EXPECT_EQ(res.config->network_mode, catbox::NetworkMode::Host);
    }

    catbox::OciSpec host_spec = catbox::default_oci_spec();
    host_spec.linux_config.namespaces = {{"pid", ""}, {"mount", ""}, {"uts", ""}, {"ipc", ""}};
    catbox::save_oci_spec_file(bundle_dir / "config.json", host_spec, true);
    {
        const std::vector<std::string_view> args{"catbox", "run", "--bundle", bundle_str};
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.config.has_value());
        EXPECT_EQ(res.config->network_mode, catbox::NetworkMode::Host);
    }
    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--bundle", bundle_str, "--net=none"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.config.has_value());
        EXPECT_EQ(res.config->network_mode, catbox::NetworkMode::None);
    }
}

TEST_F(CliRunBundleTest, RlimitShmPathsAndSeccompFlags) {
    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--rlimit", "nofile=64:128", "--rlimit=core=0",
            "--rlimit", "nofile=32:64", "--rootfs", "/tmp/r", "/bin/sh"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.config.has_value());
        ASSERT_EQ(res.config->rlimits.size(), 2U);
        EXPECT_EQ(res.config->rlimits[0].type, "RLIMIT_NOFILE");
        EXPECT_EQ(res.config->rlimits[0].soft, std::uint64_t{32});
        EXPECT_EQ(res.config->rlimits[0].hard, std::uint64_t{64});
        EXPECT_EQ(res.config->rlimits[1].type, "RLIMIT_CORE");
        EXPECT_EQ(res.config->rlimits[1].hard, std::uint64_t{0});
    }

    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--shm-size", "16M",
            "--mask-path", "/etc/secret/", "--mask-path", "/proc/kcore/",
            "--readonly-path=/var/lock/", "--readonly-path=/proc/sys/",
            "--rootfs", "/tmp/r", "/bin/sh"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.config.has_value());
        EXPECT_TRUE(res.config->mount_dev_shm);
        EXPECT_EQ(res.config->shm_size_bytes, std::uint64_t{16} * 1024U * 1024U);
        EXPECT_EQ(res.config->masked_paths.size(), 12U);
        EXPECT_EQ(res.config->masked_paths.back(), "/etc/secret");
        EXPECT_EQ(res.config->readonly_paths.size(), 6U);
        EXPECT_EQ(res.config->readonly_paths.back(), "/var/lock");
    }

    const std::filesystem::path sec_file = temp_dir() / "seccomp.json";
    {
        std::ofstream out(sec_file);
        out << R"({"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["getpriority"],"action":"SCMP_ACT_ERRNO","errnoRet":13}]})" << "\n";
    }
    const std::string sec_path_str = sec_file.string();

    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--seccomp", sec_path_str, "--rootfs", "/tmp/r", "/bin/sh"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.config.has_value());
        EXPECT_TRUE(res.config->seccomp.has_value());
    }
    {
        const std::vector<std::string_view> args{
            "catbox", "run", "--no-seccomp", "--rootfs", "/tmp/r", "/bin/sh"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Ok);
        ASSERT_TRUE(res.config.has_value());
        EXPECT_FALSE(res.config->seccomp.has_value());
    }
    {
        CerrCapture capture;
        const std::vector<std::string_view> args{
            "catbox", "run", "--seccomp", sec_path_str, "--no-seccomp", "--rootfs", "/tmp/r", "/bin/sh"
        };
        const catbox::ParseResult res = catbox::parse_run_args(args);
        EXPECT_EQ(res.status, catbox::ParseStatus::Error);
        EXPECT_FALSE(capture.str().empty());
    }
}

}
