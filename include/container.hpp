#pragma once

#include <string>
#include <vector>

namespace catbox {

struct ContainerConfig {
    std::string rootfs_path;
    std::string hostname = "catbox";
    std::vector<std::string> command;
    bool verbose = false;
    bool new_session = false;
};

} // namespace catbox
