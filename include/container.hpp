#pragma once

#include <string>
#include <vector>

namespace catbox {

struct ContainerConfig {
    std::string rootfs_path;
    std::string hostname = "catbox";
    std::string container_id;
    std::vector<std::string> command;
    bool verbose = false;
    bool new_session = false;
};

}
