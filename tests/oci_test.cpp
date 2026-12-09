#include "oci.hpp"
#include "test_helpers.hpp"

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

using catbox_test::TempDirFixture;

class OciSpecTest : public TempDirFixture {};

TEST(OciModelTest, DefaultSpecAndSerializationRoundTrip) {
    const catbox::OciSpec spec = catbox::default_oci_spec();
    EXPECT_EQ(spec.oci_version, "1.0.2");
    EXPECT_EQ(spec.hostname, "catbox");
    EXPECT_EQ(spec.root.path, "rootfs");
    EXPECT_FALSE(spec.root.readonly);
    EXPECT_FALSE(spec.process.terminal);
    EXPECT_EQ(spec.process.user.uid, 0U);
    EXPECT_EQ(spec.process.user.gid, 0U);
    EXPECT_EQ(spec.process.args, std::vector<std::string>{"/bin/sh"});
    EXPECT_EQ(spec.process.cwd, "/");
    EXPECT_TRUE(spec.process.no_new_privileges);
    ASSERT_TRUE(spec.process.capabilities.has_value());
    {
        const std::vector<std::string> expected_caps = {
            "CAP_AUDIT_WRITE",
            "CAP_KILL",
            "CAP_NET_BIND_SERVICE"
        };
        EXPECT_EQ(spec.process.capabilities->bounding, expected_caps);
        EXPECT_EQ(spec.process.capabilities->effective, expected_caps);
        EXPECT_EQ(spec.process.capabilities->permitted, expected_caps);
        EXPECT_TRUE(spec.process.capabilities->inheritable.empty());
        EXPECT_TRUE(spec.process.capabilities->ambient.empty());
    }
    ASSERT_EQ(spec.process.rlimits.size(), 1U);
    EXPECT_EQ(spec.process.rlimits[0].type, "RLIMIT_NOFILE");
    EXPECT_EQ(spec.process.rlimits[0].soft, std::uint64_t{1024});
    EXPECT_EQ(spec.process.rlimits[0].hard, std::uint64_t{1024});

    ASSERT_EQ(spec.mounts.size(), 3U);
    EXPECT_EQ(spec.mounts[0].destination, "/proc");
    EXPECT_EQ(spec.mounts[0].type, "proc");
    EXPECT_EQ(spec.mounts[1].destination, "/dev");
    EXPECT_EQ(spec.mounts[1].type, "tmpfs");
    EXPECT_EQ(spec.mounts[2].destination, "/dev/shm");
    EXPECT_EQ(spec.mounts[2].type, "tmpfs");

    ASSERT_EQ(spec.linux_config.namespaces.size(), 5U);
    EXPECT_EQ(spec.linux_config.namespaces[0].type, "pid");
    EXPECT_EQ(spec.linux_config.namespaces[1].type, "network");
    EXPECT_EQ(spec.linux_config.namespaces[2].type, "ipc");
    EXPECT_EQ(spec.linux_config.namespaces[3].type, "uts");
    EXPECT_EQ(spec.linux_config.namespaces[4].type, "mount");

    EXPECT_EQ(spec.linux_config.masked_paths, catbox::default_masked_paths());
    EXPECT_EQ(spec.linux_config.readonly_paths, catbox::default_readonly_paths());
    EXPECT_TRUE(spec.linux_config.seccomp.has_value());

    const std::string formatted = catbox::serialize_oci_spec(spec);
    const nlohmann::json parsed_json = nlohmann::json::parse(formatted);
    EXPECT_EQ(parsed_json.at("ociVersion"), "1.0.2");
    EXPECT_EQ(parsed_json.at("hostname"), "catbox");
    EXPECT_EQ(parsed_json.at("root").at("path"), "rootfs");
    EXPECT_EQ(parsed_json.at("process").at("args"), nlohmann::json::array({"/bin/sh"}));
    EXPECT_EQ(parsed_json.at("process").at("noNewPrivileges"), true);
    EXPECT_EQ(parsed_json.at("process").at("rlimits").size(), 1U);
    EXPECT_EQ(parsed_json.at("linux").at("namespaces").size(), 5U);
    EXPECT_EQ(parsed_json.at("linux").at("maskedPaths").size(), 11U);
    EXPECT_EQ(parsed_json.at("linux").at("readonlyPaths").size(), 5U);
    EXPECT_TRUE(parsed_json.at("linux").contains("seccomp"));
    EXPECT_FALSE(parsed_json.at("linux").contains("resources"));

    const catbox::OciSpec round_trip = catbox::parse_oci_spec(formatted);
    EXPECT_EQ(round_trip.oci_version, spec.oci_version);
    EXPECT_EQ(round_trip.hostname, spec.hostname);
    EXPECT_EQ(round_trip.root.path, spec.root.path);
    EXPECT_EQ(round_trip.root.readonly, spec.root.readonly);
    EXPECT_EQ(round_trip.process.terminal, spec.process.terminal);
    EXPECT_EQ(round_trip.process.user.uid, spec.process.user.uid);
    EXPECT_EQ(round_trip.process.user.gid, spec.process.user.gid);
    EXPECT_EQ(round_trip.process.args, spec.process.args);
    EXPECT_EQ(round_trip.process.env, spec.process.env);
    EXPECT_EQ(round_trip.process.cwd, spec.process.cwd);
    EXPECT_EQ(round_trip.process.no_new_privileges, spec.process.no_new_privileges);
    EXPECT_EQ(round_trip.process.capabilities.has_value(), spec.process.capabilities.has_value());
    EXPECT_EQ(round_trip.process.rlimits.size(), spec.process.rlimits.size());
    EXPECT_EQ(round_trip.mounts.size(), spec.mounts.size());
    EXPECT_EQ(round_trip.linux_config.namespaces.size(), spec.linux_config.namespaces.size());
    EXPECT_EQ(round_trip.linux_config.masked_paths, spec.linux_config.masked_paths);
    EXPECT_EQ(round_trip.linux_config.readonly_paths, spec.linux_config.readonly_paths);
    EXPECT_EQ(round_trip.linux_config.seccomp.has_value(), spec.linux_config.seccomp.has_value());

    const std::string compact = catbox::serialize_oci_spec(spec, -1);
    EXPECT_EQ(compact.find('\n'), std::string::npos);
    const catbox::OciSpec compact_parsed = catbox::parse_oci_spec(compact);
    EXPECT_EQ(compact_parsed.oci_version, spec.oci_version);
    EXPECT_EQ(compact_parsed.process.args, spec.process.args);
}

TEST(OciModelTest, CustomSpecParsingAndNullHandling) {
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
    EXPECT_EQ(parsed.oci_version, "1.1.0");
    EXPECT_EQ(parsed.hostname, "web-01");
    EXPECT_EQ(parsed.root.path, "/srv/rootfs");
    EXPECT_TRUE(parsed.root.readonly);
    EXPECT_TRUE(parsed.process.terminal);
    EXPECT_EQ(parsed.process.user.uid, 1000U);
    EXPECT_EQ(parsed.process.user.gid, 2000U);
    ASSERT_EQ(parsed.process.args.size(), 2U);
    EXPECT_EQ(parsed.process.args[0], "/bin/echo");
    EXPECT_TRUE(parsed.process.args[1].empty());
    EXPECT_EQ(parsed.process.env, (std::vector<std::string>{"PATH=/bin", "APP_ENV=prod"}));
    EXPECT_EQ(parsed.process.cwd, "/app");
    EXPECT_FALSE(parsed.process.no_new_privileges);
    ASSERT_TRUE(parsed.process.capabilities.has_value());
    EXPECT_EQ(parsed.process.capabilities->bounding, std::vector<std::string>{"CAP_NET_BIND_SERVICE"});
    EXPECT_EQ(parsed.mounts.size(), 1U);
    EXPECT_EQ(parsed.linux_config.cgroups_path, "/catbox/web-01");
    ASSERT_EQ(parsed.linux_config.namespaces.size(), 2U);
    EXPECT_EQ(parsed.linux_config.namespaces[0].path, "/proc/123/ns/pid");
    EXPECT_TRUE(parsed.linux_config.namespaces[1].path.empty());
    ASSERT_TRUE(parsed.linux_config.resources.has_value());
    {
        const auto& res = *parsed.linux_config.resources;
        ASSERT_TRUE(res.memory.has_value());
        EXPECT_EQ(res.memory->limit, std::uint64_t{67108864});
        ASSERT_TRUE(res.cpu.has_value());
        EXPECT_EQ(res.cpu->quota, std::uint64_t{50000});
        EXPECT_EQ(res.cpu->period, std::uint64_t{100000});
        ASSERT_TRUE(res.pids.has_value());
        EXPECT_EQ(res.pids->limit, std::uint64_t{64});
    }

    const catbox::OciSpec rt = catbox::parse_oci_spec(catbox::serialize_oci_spec(parsed));
    EXPECT_EQ(rt.linux_config.cgroups_path, "/catbox/web-01");
    ASSERT_TRUE(rt.linux_config.resources.has_value());
    EXPECT_EQ(rt.linux_config.resources->memory->limit, std::uint64_t{67108864});
    EXPECT_EQ(rt.linux_config.resources->cpu->quota, std::uint64_t{50000});
    EXPECT_EQ(rt.linux_config.resources->cpu->period, std::uint64_t{100000});
    EXPECT_EQ(rt.linux_config.resources->pids->limit, std::uint64_t{64});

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
    EXPECT_FALSE(unlimited.process.no_new_privileges);
    EXPECT_FALSE(unlimited.process.capabilities.has_value());
    ASSERT_TRUE(unlimited.linux_config.resources.has_value());
    {
        const auto& res = *unlimited.linux_config.resources;
        ASSERT_TRUE(res.memory.has_value());
        EXPECT_FALSE(res.memory->limit.has_value());
        ASSERT_TRUE(res.cpu.has_value());
        EXPECT_FALSE(res.cpu->quota.has_value());
        EXPECT_EQ(res.cpu->period, std::uint64_t{100000});
        ASSERT_TRUE(res.pids.has_value());
        EXPECT_FALSE(res.pids->limit.has_value());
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
    EXPECT_FALSE(null_res.linux_config.resources.has_value());
    EXPECT_TRUE(null_res.process.env.empty());
    EXPECT_TRUE(null_res.process.rlimits.empty());
    ASSERT_TRUE(null_res.process.capabilities.has_value());
    EXPECT_TRUE(null_res.process.capabilities->bounding.empty());
    EXPECT_EQ(null_res.process.capabilities->effective, std::vector<std::string>{"CAP_KILL"});
    EXPECT_TRUE(null_res.mounts.empty());
    EXPECT_TRUE(null_res.linux_config.namespaces.empty());
    EXPECT_TRUE(null_res.linux_config.masked_paths.empty());
    EXPECT_TRUE(null_res.linux_config.readonly_paths.empty());
    EXPECT_FALSE(null_res.linux_config.seccomp.has_value());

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
    EXPECT_EQ(null_mount_opts.hostname, "catbox");
    EXPECT_FALSE(null_mount_opts.root.readonly);
    EXPECT_EQ(null_mount_opts.process.cwd, "/");
    EXPECT_EQ(null_mount_opts.process.user.uid, 0U);
    EXPECT_EQ(null_mount_opts.process.user.gid, 0U);
    ASSERT_EQ(null_mount_opts.mounts.size(), 1U);
    EXPECT_TRUE(null_mount_opts.mounts[0].options.empty());
}

TEST(OciModelTest, ContainerAbsPathValidationAndNormalization) {
    EXPECT_TRUE(catbox::is_valid_container_abs_path("/proc/kcore"));
    EXPECT_TRUE(catbox::is_valid_container_abs_path("/sys/firmware"));
    EXPECT_TRUE(catbox::is_valid_container_abs_path("/a/.hidden/file"));
    EXPECT_FALSE(catbox::is_valid_container_abs_path(""));
    EXPECT_FALSE(catbox::is_valid_container_abs_path("proc/kcore"));
    EXPECT_FALSE(catbox::is_valid_container_abs_path("/proc/../etc/passwd"));
    EXPECT_FALSE(catbox::is_valid_container_abs_path("/proc/.."));
    EXPECT_FALSE(catbox::is_valid_container_abs_path(std::string_view("/proc\0/kcore", 12)));

    EXPECT_EQ(catbox::normalize_container_abs_path("/"), std::optional<std::string>("/"));
    EXPECT_EQ(catbox::normalize_container_abs_path("//"), std::optional<std::string>("/"));
    EXPECT_EQ(catbox::normalize_container_abs_path("/."), std::optional<std::string>("/"));
    EXPECT_EQ(catbox::normalize_container_abs_path("/./"), std::optional<std::string>("/"));
    EXPECT_EQ(catbox::normalize_container_abs_path("/proc/kcore/"), std::optional<std::string>("/proc/kcore"));
    EXPECT_EQ(catbox::normalize_container_abs_path("/proc/./kcore//"), std::optional<std::string>("/proc/kcore"));
    EXPECT_EQ(catbox::normalize_container_abs_path("/a/.hidden/file"), std::optional<std::string>("/a/.hidden/file"));
    EXPECT_FALSE(catbox::normalize_container_abs_path("/proc/../etc").has_value());
    EXPECT_FALSE(catbox::normalize_container_abs_path("proc/kcore").has_value());
    EXPECT_FALSE(catbox::normalize_container_abs_path("").has_value());
}

TEST(OciModelTest, ShmMaskedAndReadonlySpecConversion) {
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
    EXPECT_TRUE(shm_cfg.mount_dev_shm);
    EXPECT_EQ(shm_cfg.shm_size_bytes, std::uint64_t{8} * 1024U * 1024U);
    EXPECT_EQ(shm_cfg.masked_paths, std::vector<std::string>{"/proc/kcore"});
    EXPECT_EQ(shm_cfg.readonly_paths, std::vector<std::string>{"/proc/sys"});
}

class InvalidOciSpecParamTest : public ::testing::TestWithParam<std::string> {};

TEST_P(InvalidOciSpecParamTest, RejectsMalformedOrInvalidOciJson) {
    EXPECT_THROW((void)catbox::parse_oci_spec(GetParam()), std::runtime_error);
}

INSTANTIATE_TEST_SUITE_P(
    OciValidationErrors,
    InvalidOciSpecParamTest,
    ::testing::Values(
        std::string("{bad"),
        std::string("[]"),
        std::string(R"({"root":{"path":"rootfs"},"process":{"args":["/bin/sh"]}})"),
        std::string(R"({"ociVersion":"","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]}})"),
        std::string(R"({"ociVersion":"2.0.0","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]}})"),
        std::string(R"({"ociVersion":"0.9.0","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]}})"),
        std::string(R"({"ociVersion":"1.x.0","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]}})"),
        std::string(R"({"ociVersion":"1.0.2","process":{"args":["/bin/sh"]}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":""},"process":{"args":["/bin/sh"]}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":[]}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":[""]}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"],"cwd":"app"}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"],"env":["NOEQUALS"]}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"],"env":["=val"]}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"],"user":{"uid":-1}}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"],"capabilities":{"bounding":["SYS_ADMIN"]}}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"],"capabilities":{"bounding":["CAP_NONEXISTENT"]}}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"],"capabilities":{"effective":["CAP_KILL"]}}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"],"capabilities":{"bounding":["CAP_KILL"],"permitted":["CAP_KILL"],"ambient":["CAP_KILL"]}}})"),
        std::string(R"({"ociVersion":"1.0.2","hostname":"-bad","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"mounts":[{"destination":"proc","type":"proc","source":"proc"}]})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"namespaces":[{"type":"unknown_ns"}]}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"resources":{"memory":{"limit":0}}}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"resources":{"memory":{"limit":1024}}}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"resources":{"memory":{"limit":-2}}}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"resources":{"memory":{"limit":"64M"}}}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"resources":{"cpu":{"quota":0}}}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"resources":{"cpu":{"quota":500}}}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"resources":{"cpu":{"quota":-2}}}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"resources":{"cpu":{"quota":50.5}}}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"resources":{"cpu":{"period":999}}}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"resources":{"cpu":{"period":1000001}}}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"resources":{"pids":{"limit":0}}}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"resources":{"pids":{"limit":-2}}}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"resources":{"pids":{"limit":4194305}}}})"),
        std::string(R"({"ociVersion":"1.0.2","hostname":"a\u0000b","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh","x\u0000y"]}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"mounts":[{"destination":"/proc\u0000bad","type":"proc","source":"proc"}]})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"cgroupsPath":"/catbox/id\u0000bad"}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"],"rlimits":[{"type":"RLIMIT_NOFILE","soft":2048,"hard":1024}]}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"],"rlimits":[{"type":"nofile","soft":10,"hard":10}]}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"],"rlimits":[{"type":"RLIMIT_NOFILE","soft":10,"hard":10},{"type":"RLIMIT_NOFILE","soft":20,"hard":20}]}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/true"]},"mounts":[{"destination":"/dev/shm","type":"tmpfs","source":"shm","options":["size=bad"]}]})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/true"]},"mounts":[{"destination":"/dev/shm/","type":"tmpfs","source":"shm","options":["size=bad"]}]})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/true"]},"mounts":[{"destination":"/proc/../etc","type":"proc","source":"proc"}]})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/true"],"cwd":"/tmp/../etc"}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/true"]},"linux":{"maskedPaths":["/proc/../etc"]}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/true"]},"linux":{"maskedPaths":["/"]}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/true"]},"linux":{"maskedPaths":["//"]}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/true"]},"linux":{"maskedPaths":["/."]}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/true"]},"linux":{"maskedPaths":["/./"]}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/true"]},"linux":{"readonlyPaths":["proc/sys"]}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"seccomp":{"defaultAction":"SCMP_ACT_BAD"}}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"seccomp":{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":[],"action":"SCMP_ACT_ERRNO"}]}}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"seccomp":{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["UPPER"],"action":"SCMP_ACT_ERRNO"}]}}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"seccomp":{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["read"],"action":"SCMP_ACT_ERRNO","args":[{"index":6,"value":0,"op":"SCMP_CMP_EQ"}]}]}}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"seccomp":{"defaultAction":"SCMP_ACT_NOTIFY"}}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"seccomp":{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["read"],"action":"SCMP_ACT_NOTIFY"}]}}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"seccomp":{"defaultAction":"SCMP_ACT_ERRNO","defaultErrnoRet":4096}}})"),
        std::string(R"({"ociVersion":"1.0.2","root":{"path":"rootfs"},"process":{"args":["/bin/sh"]},"linux":{"seccomp":{"defaultAction":"SCMP_ACT_TRACE","defaultErrnoRet":65536}}})")
    )
);

TEST_F(OciSpecTest, SpecFileIoAndSizeCap) {
    const std::filesystem::path config_path = temp_dir() / "config.json";
    const catbox::OciSpec initial = catbox::default_oci_spec();
    catbox::save_oci_spec_file(config_path, initial, false);
    EXPECT_TRUE(std::filesystem::is_regular_file(config_path));

    const catbox::OciSpec loaded = catbox::load_oci_spec_file(config_path);
    EXPECT_EQ(loaded.oci_version, initial.oci_version);
    EXPECT_EQ(loaded.hostname, initial.hostname);
    EXPECT_EQ(loaded.root.path, initial.root.path);
    EXPECT_EQ(loaded.process.args, initial.process.args);

    EXPECT_THROW(catbox::save_oci_spec_file(config_path, initial, false), std::runtime_error);

    catbox::OciSpec updated = initial;
    updated.hostname = "reloaded-box";
    catbox::save_oci_spec_file(config_path, updated, true);
    const catbox::OciSpec reloaded = catbox::load_oci_spec_file(config_path);
    EXPECT_EQ(reloaded.hostname, "reloaded-box");

    EXPECT_THROW((void)catbox::load_oci_spec_file(temp_dir() / "missing.json"), std::runtime_error);
    EXPECT_THROW((void)catbox::load_oci_spec_file(temp_dir()), std::runtime_error);
    EXPECT_THROW(
        catbox::save_oci_spec_file(temp_dir() / "nonexistent" / "config.json", initial, false),
        std::runtime_error
    );
    EXPECT_THROW(
        catbox::save_oci_spec_file(config_path / "nested.json", initial, false),
        std::runtime_error
    );

    const std::filesystem::path huge_spec = temp_dir() / "huge_config.json";
    {
        std::ofstream out(huge_spec, std::ios::binary);
        const std::string chunk(65536U, ' ');
        for (std::size_t i = 0; i < 65U; ++i) {
            out.write(chunk.data(), static_cast<std::streamsize>(chunk.size()));
        }
    }
    EXPECT_THROW((void)catbox::load_oci_spec_file(huge_spec), std::runtime_error);
}

TEST_F(OciSpecTest, BundleToContainerConfigAndValidation) {
    const std::filesystem::path bundle_dir = make_subdir("bundle_dir");

    {
        const catbox::OciSpec spec = catbox::default_oci_spec();
        const catbox::ContainerConfig cfg = catbox::container_config_from_oci_spec(spec, bundle_dir);
        EXPECT_EQ(std::filesystem::path(cfg.rootfs_path), (bundle_dir / "rootfs").lexically_normal());
        EXPECT_EQ(cfg.hostname, "catbox");
        EXPECT_EQ(cfg.command, std::vector<std::string>{"/bin/sh"});
        EXPECT_EQ(cfg.env, spec.process.env);
        EXPECT_EQ(cfg.working_dir, "/");
        EXPECT_FALSE(cfg.readonly_rootfs);
        EXPECT_TRUE(cfg.no_new_privileges);
        EXPECT_TRUE(cfg.container_id.empty());
        EXPECT_FALSE(cfg.memory_limit_bytes.has_value());
        EXPECT_FALSE(cfg.cpu_limit.has_value());
        EXPECT_FALSE(cfg.pids_limit.has_value());
        EXPECT_EQ(cfg.network_mode, catbox::NetworkMode::None);
        EXPECT_TRUE(cfg.mount_dev_shm);
        EXPECT_EQ(cfg.shm_size_bytes, std::uint64_t{65536} * 1024U);
        EXPECT_EQ(cfg.rlimits.size(), 1U);
        EXPECT_EQ(cfg.masked_paths.size(), 11U);
        EXPECT_EQ(cfg.readonly_paths.size(), 5U);
        EXPECT_TRUE(cfg.seccomp.has_value());
    }

    {
        const std::filesystem::path abs_rootfs =
            (temp_dir() / "abs_rootfs").lexically_normal();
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
        EXPECT_EQ(cfg.rootfs_path, abs_rootfs.string());
        EXPECT_TRUE(cfg.readonly_rootfs);
        EXPECT_FALSE(cfg.no_new_privileges);
        EXPECT_EQ(cfg.hostname, "oci-node");
        EXPECT_EQ(cfg.command, (std::vector<std::string>{"/bin/sh", "-c", "pwd"}));
        EXPECT_EQ(cfg.env, (std::vector<std::string>{"PATH=/bin", "FOO=bar"}));
        EXPECT_EQ(cfg.working_dir, "/app");
        EXPECT_EQ(cfg.uid, 1000U);
        EXPECT_EQ(cfg.gid, 2000U);
        EXPECT_EQ(cfg.container_id, "web-01");
        EXPECT_EQ(cfg.memory_limit_bytes, std::uint64_t{67108864});
        ASSERT_TRUE(cfg.cpu_limit.has_value());
        EXPECT_EQ(cfg.cpu_limit->quota_us, std::uint64_t{25000});
        EXPECT_EQ(cfg.cpu_limit->period_us, std::uint64_t{50000});
        EXPECT_EQ(cfg.pids_limit, std::uint64_t{48});
    }

    {
        catbox::OciSpec spec = catbox::default_oci_spec();
        spec.linux_config.cgroups_path = "catbox/web-02";
        catbox::OciLinuxResources res;
        res.cpu = catbox::OciCpuResources{std::uint64_t{50000}, std::nullopt};
        spec.linux_config.resources = res;

        const catbox::ContainerConfig cfg = catbox::container_config_from_oci_spec(spec, bundle_dir);
        EXPECT_EQ(cfg.container_id, "web-02");
        ASSERT_TRUE(cfg.cpu_limit.has_value());
        EXPECT_EQ(cfg.cpu_limit->quota_us, std::uint64_t{50000});
        EXPECT_EQ(cfg.cpu_limit->period_us, std::uint64_t{100000});

        spec.linux_config.cgroups_path = "web-03";
        const catbox::ContainerConfig cfg_direct = catbox::container_config_from_oci_spec(spec, bundle_dir);
        EXPECT_EQ(cfg_direct.container_id, "web-03");
    }

    {
        catbox::OciSpec bad_cg = catbox::default_oci_spec();
        bad_cg.linux_config.cgroups_path = "/system.slice/foo.scope";
        EXPECT_THROW((void)catbox::container_config_from_oci_spec(bad_cg, bundle_dir), std::runtime_error);
    }

    {
        catbox::OciSpec bad_ns = catbox::default_oci_spec();
        bad_ns.linux_config.namespaces.push_back({"cgroup", "/proc/1/ns/cgroup"});
        EXPECT_THROW((void)catbox::container_config_from_oci_spec(bad_ns, bundle_dir), std::runtime_error);
    }

    {
        catbox::OciSpec dup_ns = catbox::default_oci_spec();
        dup_ns.linux_config.namespaces.push_back({"pid", ""});
        EXPECT_THROW((void)catbox::container_config_from_oci_spec(dup_ns, bundle_dir), std::runtime_error);
    }

    for (const char* unsup_ns : {"user", "cgroup", "time"}) {
        catbox::OciSpec ns_spec = catbox::default_oci_spec();
        ns_spec.linux_config.namespaces.push_back({unsup_ns, ""});
        EXPECT_THROW((void)catbox::container_config_from_oci_spec(ns_spec, bundle_dir), std::runtime_error)
            << unsup_ns;
    }

    {
        catbox::OciSpec bad_mount = catbox::default_oci_spec();
        bad_mount.mounts.push_back({"/data", "bind", "/srv/data", {"ro"}});
        EXPECT_THROW((void)catbox::container_config_from_oci_spec(bad_mount, bundle_dir), std::runtime_error);
    }

    EXPECT_THROW((void)catbox::load_oci_bundle(std::filesystem::path{}), std::runtime_error);
    EXPECT_THROW((void)catbox::load_oci_bundle(temp_dir() / "missing"), std::runtime_error);
    EXPECT_THROW((void)catbox::load_oci_bundle(bundle_dir), std::runtime_error);

    const std::filesystem::path not_dir = temp_dir() / "plain_file";
    {
        std::ofstream out(not_dir);
        out << "file\n";
    }
    EXPECT_THROW((void)catbox::load_oci_bundle(not_dir), std::runtime_error);
}

}
