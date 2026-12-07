#pragma once

#include "container.hpp"
#include "telemetry.hpp"
#include <vector>

namespace catbox {

struct DeviceNodeSpec {
    const char* name;
    unsigned int major;
    unsigned int minor;
    unsigned int mode;
};

std::vector<DeviceNodeSpec> default_dev_nodes();
void apply_no_new_privileges(bool verbose = false);
void apply_rlimits(const std::vector<OciRlimit>& rlimits, bool verbose = false);
int spawn_container_process(
    const ContainerConfig& config,
    CgroupMetrics* metrics_out = nullptr,
    ContainerRunStats* stats_out = nullptr
);

}
