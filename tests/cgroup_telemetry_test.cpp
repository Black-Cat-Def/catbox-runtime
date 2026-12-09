#include "cgroup.hpp"
#include "telemetry.hpp"
#include "test_helpers.hpp"

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <iterator>
#include <nlohmann/json.hpp>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {

using catbox_test::CerrCapture;
using catbox_test::TempDirFixture;

std::string read_text_file(const std::filesystem::path& p) {
    std::ifstream in(p);
    return std::string(
        (std::istreambuf_iterator<char>(in)),
        std::istreambuf_iterator<char>()
    );
}

class CgroupTest : public TempDirFixture {};

TEST_F(CgroupTest, ManagerLifecycleAttachAndSymlinkProtection) {
    const std::filesystem::path tmp_root = make_subdir("cg_root");

    EXPECT_THROW(
        (void)catbox::CgroupManager("t1", false, tmp_root, true),
        std::runtime_error
    );

    const std::filesystem::path expected_dir = tmp_root / "catbox" / "box-1";
    {
        catbox::CgroupManager cg("box-1", false, tmp_root, false);
        EXPECT_EQ(cg.path(), expected_dir);
        EXPECT_TRUE(std::filesystem::is_directory(expected_dir));

        const std::filesystem::path procs_file = expected_dir / "cgroup.procs";
        {
            std::ofstream procs_out(procs_file);
        }

        cg.attach_process(4242);
        EXPECT_EQ(read_text_file(procs_file), "4242\n");

        EXPECT_THROW(
            (void)catbox::CgroupManager("box-1", false, tmp_root, false),
            std::runtime_error
        );

        std::error_code ec;
        std::filesystem::remove(procs_file, ec);

        std::filesystem::create_symlink(tmp_root / "outside_target", procs_file, ec);
        EXPECT_THROW(cg.attach_process(4242), std::runtime_error);
        EXPECT_FALSE(std::filesystem::exists(tmp_root / "outside_target"));
        std::filesystem::remove(procs_file, ec);
    }

    EXPECT_FALSE(std::filesystem::exists(expected_dir));
    EXPECT_TRUE(std::filesystem::is_directory(tmp_root / "catbox"));
}

TEST(CgroupParsingTest, ControllerParsing) {
    EXPECT_TRUE(catbox::parse_cgroup_controllers("").empty());
    EXPECT_TRUE(catbox::parse_cgroup_controllers("   \t\n\r  ").empty());

    const std::vector<std::string> parsed = catbox::parse_cgroup_controllers(
        "cpuset  cpu\tio\nmemory\r\npids cpu memory\n"
    );
    const std::vector<std::string> expected{"cpuset", "cpu", "io", "memory", "pids"};
    EXPECT_EQ(parsed, expected);
}

TEST_F(CgroupTest, ControllerDelegation) {
    const std::filesystem::path tmp_root = make_subdir("cg_ctrl");
    std::filesystem::create_directories(tmp_root / "catbox");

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
        EXPECT_TRUE(cg.has_controller("memory"));
        EXPECT_TRUE(cg.has_controller("pids"));
        EXPECT_FALSE(cg.has_controller("cpu"));
        EXPECT_EQ(cg.controllers().size(), 2U);

        const catbox::CgroupControllerStatus ctrl_status = cg.controller_status();
        EXPECT_TRUE(ctrl_status.memory);
        EXPECT_TRUE(ctrl_status.pids);
        EXPECT_FALSE(ctrl_status.cpu);

        EXPECT_NO_THROW(cg.require_controller("memory"));
        EXPECT_THROW(cg.require_controller("cpu"), std::runtime_error);
    }

    EXPECT_FALSE(std::filesystem::exists(leaf_dir));
    EXPECT_EQ(read_text_file(tmp_root / "cgroup.subtree_control").rfind("+cpu", 0), 0U);
    EXPECT_EQ(read_text_file(tmp_root / "catbox" / "cgroup.subtree_control").rfind("+pids", 0), 0U);
}

TEST_F(CgroupTest, MemoryLimitAndValidation) {
    {
        const std::filesystem::path tmp_root = make_subdir("cg_mem");
        std::filesystem::create_directories(tmp_root / "catbox");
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
            EXPECT_EQ(read_text_file(mem_max), "67108864\n");
            EXPECT_EQ(read_text_file(mem_swap_max), "0\n");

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
            EXPECT_EQ(read_text_file(mem_max), std::to_string(page_size) + "\n");
            EXPECT_FALSE(std::filesystem::exists(mem_swap_max));

            EXPECT_THROW(cg.set_memory_limit(page_size - std::uint64_t{1}), std::runtime_error);

            std::error_code ec;
            std::filesystem::remove(mem_max, ec);
            std::filesystem::remove(mem_swap_max, ec);
        }
        EXPECT_FALSE(std::filesystem::exists(leaf_dir));
    }

    {
        const std::filesystem::path tmp_root = make_subdir("cg_nomem");
        std::filesystem::create_directories(tmp_root / "catbox");
        {
            std::ofstream out(tmp_root / "catbox" / "cgroup.controllers");
            out << "pids\n";
        }
        {
            std::ofstream out(tmp_root / "catbox" / "cgroup.subtree_control");
            out << "pids\n";
        }

        catbox::CgroupManager cg("nomem-box", false, tmp_root, false);
        EXPECT_THROW(
            cg.set_memory_limit(std::uint64_t{64} * 1024U * 1024U),
            std::runtime_error
        );
    }
}

TEST_F(CgroupTest, MemoryLimitFifoAndOversizedControllers) {
    const std::filesystem::path tmp_root = make_subdir("cg_fifo");
    std::filesystem::create_directories(tmp_root / "catbox");

    const std::filesystem::path ctrl_fifo = tmp_root / "catbox" / "cgroup.controllers";
    if (::mkfifo(ctrl_fifo.c_str(), 0600) == 0) {
        catbox::CgroupManager cg("fifo-box", false, tmp_root, false);
        EXPECT_TRUE(cg.controllers().empty());
    }
    std::error_code ec;
    std::filesystem::remove(ctrl_fifo, ec);

    {
        std::ofstream out(ctrl_fifo, std::ios::binary);
        out << std::string(70U * 1024U, 'x');
    }
    {
        catbox::CgroupManager cg("huge-ctrl-box", false, tmp_root, false);
        EXPECT_TRUE(cg.controllers().empty());
    }
}

TEST_F(CgroupTest, CpuLimitAndValidation) {
    {
        const std::filesystem::path tmp_root = make_subdir("cg_cpu");
        std::filesystem::create_directories(tmp_root / "catbox");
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
            EXPECT_EQ(read_text_file(cpu_max), "50000 100000\n");

            EXPECT_THROW(cg.set_cpu_limit(std::uint64_t{500}, std::uint64_t{100000}), std::runtime_error);
            EXPECT_THROW(cg.set_cpu_limit(std::uint64_t{50000}, std::uint64_t{500}), std::runtime_error);
            EXPECT_THROW(cg.set_cpu_limit(std::uint64_t{50000}, std::uint64_t{2000000}), std::runtime_error);

            std::error_code ec;
            std::filesystem::remove(cpu_max, ec);
        }
        EXPECT_FALSE(std::filesystem::exists(leaf_dir));
    }

    {
        const std::filesystem::path tmp_root = make_subdir("cg_nocpu");
        std::filesystem::create_directories(tmp_root / "catbox");
        {
            std::ofstream out(tmp_root / "catbox" / "cgroup.controllers");
            out << "memory\n";
        }
        {
            std::ofstream out(tmp_root / "catbox" / "cgroup.subtree_control");
            out << "memory\n";
        }

        catbox::CgroupManager cg("nocpu-box", false, tmp_root, false);
        EXPECT_THROW(
            cg.set_cpu_limit(std::uint64_t{50000}, std::uint64_t{100000}),
            std::runtime_error
        );
    }
}

TEST_F(CgroupTest, PidsLimitAndValidation) {
    {
        const std::filesystem::path tmp_root = make_subdir("cg_pids");
        std::filesystem::create_directories(tmp_root / "catbox");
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
            EXPECT_EQ(read_text_file(pids_max), "64\n");

            EXPECT_THROW(cg.set_pids_limit(std::uint64_t{0}), std::runtime_error);
            EXPECT_THROW(cg.set_pids_limit(std::uint64_t{4194305}), std::runtime_error);

            std::error_code ec;
            std::filesystem::remove(pids_max, ec);
        }
        EXPECT_FALSE(std::filesystem::exists(leaf_dir));
    }

    {
        const std::filesystem::path tmp_root = make_subdir("cg_nopids");
        std::filesystem::create_directories(tmp_root / "catbox");
        {
            std::ofstream out(tmp_root / "catbox" / "cgroup.controllers");
            out << "memory\n";
        }
        {
            std::ofstream out(tmp_root / "catbox" / "cgroup.subtree_control");
            out << "memory\n";
        }

        catbox::CgroupManager cg("nopids-box", false, tmp_root, false);
        EXPECT_THROW(cg.set_pids_limit(std::uint64_t{64}), std::runtime_error);
    }
}

TEST_F(CgroupTest, ManagerCollectMetricsAndMoveSemantics) {
    const std::filesystem::path tmp_root = make_subdir("cg_metrics");
    std::filesystem::create_directories(tmp_root / "catbox");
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
        EXPECT_TRUE(metrics.has_any());
        ASSERT_TRUE(metrics.cpu.has_value());
        EXPECT_EQ(metrics.cpu->usage_usec, std::uint64_t{2500});
        EXPECT_EQ(metrics.cpu->user_usec, std::uint64_t{1500});
        EXPECT_EQ(metrics.cpu->system_usec, std::uint64_t{1000});
        EXPECT_EQ(metrics.memory_current_bytes, std::uint64_t{65536});
        EXPECT_EQ(metrics.memory_peak_bytes, std::uint64_t{131072});
        EXPECT_EQ(metrics.pids_current, std::uint64_t{2});
        EXPECT_EQ(metrics.pids_peak, std::uint64_t{5});

        std::error_code ec;
        std::filesystem::remove(cg.path() / "cpu.stat", ec);
        std::filesystem::remove(cg.path() / "memory.current", ec);
        std::filesystem::remove(cg.path() / "memory.peak", ec);
        std::filesystem::remove(cg.path() / "pids.current", ec);
        std::filesystem::remove(cg.path() / "pids.peak", ec);

        catbox::CgroupManager moved_cg(std::move(cg));
        EXPECT_THROW((void)cg.collect_metrics(), std::runtime_error);
        (void)moved_cg;
    }

    EXPECT_FALSE(std::filesystem::exists(leaf_dir));
}

class TelemetryTest : public TempDirFixture {};

TEST(TelemetryParsingTest, Uint64Parsing) {
    EXPECT_EQ(catbox::parse_cgroup_uint64("0"), std::uint64_t{0});
    EXPECT_EQ(catbox::parse_cgroup_uint64("0\n"), std::uint64_t{0});
    EXPECT_EQ(catbox::parse_cgroup_uint64("4096\n"), std::uint64_t{4096});
    EXPECT_EQ(catbox::parse_cgroup_uint64("  \t 123456789 \r\n"), std::uint64_t{123456789});
    EXPECT_EQ(
        catbox::parse_cgroup_uint64("18446744073709551615"),
        std::uint64_t{18446744073709551615ULL}
    );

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
        EXPECT_FALSE(catbox::parse_cgroup_uint64(raw).has_value());
    }
}

TEST(TelemetryParsingTest, CpuStatParsing) {
    {
        const auto parsed = catbox::parse_cpu_stat(
            "usage_usec 12345\n"
            "user_usec 8000\n"
            "system_usec 4345\n"
        );
        ASSERT_TRUE(parsed.has_value());
        EXPECT_TRUE(parsed->has_any());
        EXPECT_EQ(parsed->usage_usec, std::uint64_t{12345});
        EXPECT_EQ(parsed->user_usec, std::uint64_t{8000});
        EXPECT_EQ(parsed->system_usec, std::uint64_t{4345});
        EXPECT_FALSE(parsed->nr_periods.has_value());
        EXPECT_FALSE(parsed->nr_throttled.has_value());
        EXPECT_FALSE(parsed->throttled_usec.has_value());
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
        ASSERT_TRUE(parsed.has_value());
        EXPECT_TRUE(parsed->has_any());
        EXPECT_EQ(parsed->usage_usec, std::uint64_t{987654});
        EXPECT_EQ(parsed->user_usec, std::uint64_t{500000});
        EXPECT_EQ(parsed->system_usec, std::uint64_t{487654});
        EXPECT_EQ(parsed->nr_periods, std::uint64_t{42});
        EXPECT_EQ(parsed->nr_throttled, std::uint64_t{7});
        EXPECT_EQ(parsed->throttled_usec, std::uint64_t{25000});
    }

    {
        const auto parsed = catbox::parse_cpu_stat("usage_usec 0");
        ASSERT_TRUE(parsed.has_value());
        EXPECT_TRUE(parsed->has_any());
        EXPECT_EQ(parsed->usage_usec, std::uint64_t{0});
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
        EXPECT_FALSE(catbox::parse_cpu_stat(raw).has_value());
    }
}

TEST_F(TelemetryTest, CollectCgroupMetricsFullPartialAndMalformed) {
    {
        const std::filesystem::path dir = make_subdir("metrics_full");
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
        EXPECT_TRUE(metrics.has_any());
        ASSERT_TRUE(metrics.cpu.has_value());
        EXPECT_EQ(metrics.cpu->usage_usec, std::uint64_t{54321});
        EXPECT_EQ(metrics.cpu->user_usec, std::uint64_t{30000});
        EXPECT_EQ(metrics.cpu->system_usec, std::uint64_t{24321});
        EXPECT_EQ(metrics.cpu->nr_periods, std::uint64_t{10});
        EXPECT_EQ(metrics.cpu->nr_throttled, std::uint64_t{2});
        EXPECT_EQ(metrics.cpu->throttled_usec, std::uint64_t{5000});
        EXPECT_EQ(metrics.memory_current_bytes, std::uint64_t{1048576});
        EXPECT_EQ(metrics.memory_peak_bytes, std::uint64_t{2097152});
        EXPECT_EQ(metrics.pids_current, std::uint64_t{4});
        EXPECT_EQ(metrics.pids_peak, std::uint64_t{9});
    }

    {
        const std::filesystem::path dir = make_subdir("metrics_partial");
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
        EXPECT_TRUE(capture.str().empty());
        EXPECT_TRUE(metrics.has_any());
        ASSERT_TRUE(metrics.cpu.has_value());
        EXPECT_EQ(metrics.cpu->usage_usec, std::uint64_t{100});
        EXPECT_EQ(metrics.memory_current_bytes, std::uint64_t{4096});
        EXPECT_FALSE(metrics.memory_peak_bytes.has_value());
        EXPECT_EQ(metrics.pids_current, std::uint64_t{1});
        EXPECT_FALSE(metrics.pids_peak.has_value());
    }

    {
        const std::filesystem::path dir = make_subdir("metrics_bad");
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
        EXPECT_FALSE(capture.str().empty());
        EXPECT_TRUE(metrics.has_any());
        EXPECT_FALSE(metrics.cpu.has_value());
        EXPECT_FALSE(metrics.memory_current_bytes.has_value());
        EXPECT_EQ(metrics.pids_current, std::uint64_t{3});
    }

    {
        const catbox::CgroupMetrics empty_path_metrics =
            catbox::collect_cgroup_metrics(std::filesystem::path{}, false);
        EXPECT_FALSE(empty_path_metrics.has_any());

        CerrCapture capture;
        const catbox::CgroupMetrics missing_metrics =
            catbox::collect_cgroup_metrics(temp_dir() / "nonexistent_dir", true);
        EXPECT_TRUE(capture.str().empty());
        EXPECT_FALSE(missing_metrics.has_any());
    }
}

TEST_F(TelemetryTest, CollectCgroupMetricsSpecialFilesAndSymlinks) {
    {
        const std::filesystem::path dir = make_subdir("metrics_special");
        std::filesystem::create_directories(dir / "pids.current");
        std::error_code ec;

        {
            CerrCapture capture;
            const catbox::CgroupMetrics metrics = catbox::collect_cgroup_metrics(dir, true);
            EXPECT_FALSE(metrics.pids_current.has_value());
            EXPECT_NE(capture.str().find("pids.current"), std::string::npos);
        }
        std::filesystem::remove(dir / "pids.current", ec);

        const std::filesystem::path mem_path = dir / "memory.current";
        if (::mkfifo(mem_path.c_str(), 0600) == 0) {
            CerrCapture capture;
            const catbox::CgroupMetrics metrics = catbox::collect_cgroup_metrics(dir, true);
            EXPECT_FALSE(metrics.memory_current_bytes.has_value());
            EXPECT_NE(capture.str().find("memory.current"), std::string::npos);
            std::filesystem::remove(mem_path, ec);
        }

        {
            std::ofstream out(mem_path, std::ios::binary);
            out << std::string(1024U * 1024U + 16U, '1');
        }
        {
            CerrCapture capture;
            const catbox::CgroupMetrics metrics = catbox::collect_cgroup_metrics(dir, true);
            EXPECT_FALSE(metrics.memory_current_bytes.has_value());
            EXPECT_NE(capture.str().find("memory.current"), std::string::npos);
        }
        std::filesystem::remove(mem_path, ec);
    }

    {
        const std::filesystem::path dir = make_subdir("metrics_symlink");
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
            EXPECT_FALSE(metrics.memory_current_bytes.has_value());
            EXPECT_FALSE(capture.str().empty());
        }
    }
}

TEST(TelemetryFormattingTest, FormattingUnitsBytesAndDuration) {
    EXPECT_EQ(catbox::format_bytes(std::uint64_t{0}), "0 Б");
    EXPECT_EQ(catbox::format_bytes(std::uint64_t{1023}), "1023 Б");
    EXPECT_EQ(catbox::format_bytes(std::uint64_t{1024}), "1.00 KiB");
    EXPECT_EQ(catbox::format_bytes(std::uint64_t{1536}), "1.50 KiB");
    EXPECT_EQ(catbox::format_bytes(std::uint64_t{262144}), "256.00 KiB");
    EXPECT_EQ(catbox::format_bytes(std::uint64_t{1048575}), "1.00 MiB");
    EXPECT_EQ(catbox::format_bytes(std::uint64_t{67108864}), "64.00 MiB");
    EXPECT_EQ(catbox::format_bytes(std::uint64_t{1073741824}), "1.00 GiB");
    EXPECT_EQ(catbox::format_bytes(std::uint64_t{1099511627776ULL}), "1.00 TiB");
    EXPECT_EQ(catbox::format_bytes(std::uint64_t{18446744073709551615ULL}), "16.00 EiB");

    EXPECT_EQ(catbox::format_duration_usec(std::uint64_t{0}), "0 мкс");
    EXPECT_EQ(catbox::format_duration_usec(std::uint64_t{999}), "999 мкс");
    EXPECT_EQ(catbox::format_duration_usec(std::uint64_t{1000}), "1.00 мс");
    EXPECT_EQ(catbox::format_duration_usec(std::uint64_t{8438}), "8.44 мс");
    EXPECT_EQ(catbox::format_duration_usec(std::uint64_t{999999}), "1.00 с");
    EXPECT_EQ(catbox::format_duration_usec(std::uint64_t{1848301}), "1.85 с");
    EXPECT_EQ(catbox::format_duration_usec(std::uint64_t{60000000}), "60.00 с");
}

TEST(TelemetryFormattingTest, StatsTextAndJsonFullAndSparse) {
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
        EXPECT_NE(text.find("--- Статистика контейнера (mybox) ---"), std::string::npos);
        EXPECT_NE(text.find("Код возврата:       0\n"), std::string::npos);
        EXPECT_NE(text.find("Время выполнения:   1.23 с (1234567 мкс)\n"), std::string::npos);
        EXPECT_NE(text.find("CPU (всего):        102.64 мс (user: 99.56 мс, system: 3.08 мс)\n"), std::string::npos);
        EXPECT_NE(text.find("Лимит CPU:          0.50 CPU (50000/100000 мкс)\n"), std::string::npos);
        EXPECT_NE(text.find("Троттлинг CPU:      2 из 20 периодов (25.00 мс)\n"), std::string::npos);
        EXPECT_NE(text.find("Память (пик):       256.00 KiB (262144 Б) / лимит 64.00 MiB (0.39%)\n"), std::string::npos);
        EXPECT_NE(text.find("Память (текущая):   256.00 KiB (262144 Б)\n"), std::string::npos);
        EXPECT_NE(text.find("Процессы (пик):     4 / лимит 32\n"), std::string::npos);
        EXPECT_NE(text.find("Процессы (текущие): 0\n"), std::string::npos);

        const std::size_t first_nl = text.find('\n');
        const std::size_t last_nl = text.rfind('\n', text.size() - 2U);
        ASSERT_NE(first_nl, std::string::npos);
        ASSERT_NE(last_nl, std::string::npos);
        const std::string first_line = text.substr(0U, first_nl);
        const std::string last_line = text.substr(last_nl + 1U, text.size() - last_nl - 2U);
        std::size_t first_cps = 0U;
        for (const char ch : first_line) {
            if ((static_cast<unsigned char>(ch) & 0xC0U) != 0x80U) {
                ++first_cps;
            }
        }
        EXPECT_EQ(last_line, std::string(first_cps, '-'));

        const std::string pretty_json = catbox::format_container_stats_json(stats, 2);
        ASSERT_FALSE(pretty_json.empty());
        EXPECT_EQ(pretty_json.back(), '\n');
        const nlohmann::json parsed = nlohmann::json::parse(pretty_json);
        EXPECT_EQ(parsed.at("containerId"), "mybox");
        EXPECT_EQ(parsed.at("exitCode"), 0);
        EXPECT_TRUE(parsed.at("termSignal").is_null());
        EXPECT_EQ(parsed.at("wallTimeUsec"), std::uint64_t{1234567});
        EXPECT_EQ(parsed.at("limits").at("memoryBytes"), std::uint64_t{67108864});
        EXPECT_EQ(parsed.at("limits").at("cpuQuotaUsec"), std::uint64_t{50000});
        EXPECT_EQ(parsed.at("limits").at("cpuPeriodUsec"), std::uint64_t{100000});
        EXPECT_EQ(parsed.at("limits").at("pidsMax"), std::uint64_t{32});
        EXPECT_EQ(parsed.at("cpu").at("usageUsec"), std::uint64_t{102644});
        EXPECT_EQ(parsed.at("cpu").at("userUsec"), std::uint64_t{99564});
        EXPECT_EQ(parsed.at("cpu").at("systemUsec"), std::uint64_t{3080});
        EXPECT_EQ(parsed.at("cpu").at("nrPeriods"), std::uint64_t{20});
        EXPECT_EQ(parsed.at("cpu").at("nrThrottled"), std::uint64_t{2});
        EXPECT_EQ(parsed.at("cpu").at("throttledUsec"), std::uint64_t{25000});
        EXPECT_EQ(parsed.at("memory").at("currentBytes"), std::uint64_t{262144});
        EXPECT_EQ(parsed.at("memory").at("peakBytes"), std::uint64_t{262144});
        EXPECT_EQ(parsed.at("pids").at("current"), std::uint64_t{0});
        EXPECT_EQ(parsed.at("pids").at("peak"), std::uint64_t{4});

        const std::string compact_json = catbox::format_container_stats_json(stats, -1);
        ASSERT_FALSE(compact_json.empty());
        EXPECT_EQ(compact_json.back(), '\n');
        EXPECT_EQ(compact_json.find('\n'), compact_json.size() - 1U);
        const nlohmann::json parsed_compact = nlohmann::json::parse(compact_json);
        EXPECT_EQ(parsed_compact, parsed);
    }

    {
        catbox::ContainerRunStats sparse;
        sparse.exit_code = 137;
        sparse.wall_time_usec = std::uint64_t{450};

        const std::string text_exit = catbox::format_container_stats_text(sparse);
        EXPECT_NE(text_exit.find("--- Статистика контейнера (unknown) ---"), std::string::npos);
        EXPECT_NE(text_exit.find("Код возврата:       137\n"), std::string::npos);
        EXPECT_EQ(text_exit.find("(сигнал 9)"), std::string::npos);
        EXPECT_NE(text_exit.find("Время выполнения:   450 мкс\n"), std::string::npos);
        EXPECT_NE(text_exit.find("CPU (всего):        н/д\n"), std::string::npos);
        EXPECT_EQ(text_exit.find("Лимит CPU:"), std::string::npos);
        EXPECT_EQ(text_exit.find("Троттлинг CPU:"), std::string::npos);
        EXPECT_NE(text_exit.find("Память (пик):       н/д\n"), std::string::npos);
        EXPECT_NE(text_exit.find("Память (текущая):   н/д\n"), std::string::npos);
        EXPECT_NE(text_exit.find("Процессы (пик):     н/д\n"), std::string::npos);
        EXPECT_NE(text_exit.find("Процессы (текущие): н/д\n"), std::string::npos);

        const nlohmann::json parsed_exit = nlohmann::json::parse(catbox::format_container_stats_json(sparse));
        EXPECT_EQ(parsed_exit.at("containerId"), "");
        EXPECT_EQ(parsed_exit.at("exitCode"), 137);
        EXPECT_TRUE(parsed_exit.at("termSignal").is_null());
        EXPECT_EQ(parsed_exit.at("wallTimeUsec"), std::uint64_t{450});
        EXPECT_TRUE(parsed_exit.at("limits").at("memoryBytes").is_null());
        EXPECT_TRUE(parsed_exit.at("limits").at("cpuQuotaUsec").is_null());
        EXPECT_TRUE(parsed_exit.at("limits").at("cpuPeriodUsec").is_null());
        EXPECT_TRUE(parsed_exit.at("limits").at("pidsMax").is_null());
        EXPECT_TRUE(parsed_exit.at("cpu").at("usageUsec").is_null());
        EXPECT_TRUE(parsed_exit.at("memory").at("currentBytes").is_null());
        EXPECT_TRUE(parsed_exit.at("memory").at("peakBytes").is_null());
        EXPECT_TRUE(parsed_exit.at("pids").at("current").is_null());
        EXPECT_TRUE(parsed_exit.at("pids").at("peak").is_null());

        sparse.term_signal = 9;
        sparse.memory_limit_bytes = std::uint64_t{8} * 1024U * 1024U * 1024U;
        sparse.metrics.memory_peak_bytes = std::uint64_t{256} * 1024U;
        sparse.cpu_limit = catbox::CpuLimit{std::uint64_t{1000}, std::uint64_t{1000000}};

        const std::string text_sig = catbox::format_container_stats_text(sparse);
        EXPECT_NE(text_sig.find("Код возврата:       137 (сигнал 9)\n"), std::string::npos);
        EXPECT_NE(text_sig.find("Лимит CPU:          <0.01 CPU (1000/1000000 мкс)\n"), std::string::npos);
        EXPECT_NE(text_sig.find("Память (пик):       256.00 KiB (262144 Б) / лимит 8.00 GiB (<0.01%)\n"), std::string::npos);

        const nlohmann::json parsed_sig = nlohmann::json::parse(catbox::format_container_stats_json(sparse));
        EXPECT_EQ(parsed_sig.at("exitCode"), 137);
        EXPECT_EQ(parsed_sig.at("termSignal"), 9);
    }
}

}
