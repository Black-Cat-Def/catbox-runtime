#pragma once

#include "container.hpp"

namespace catbox {

void apply_no_new_privileges(bool verbose = false);
int spawn_container_process(const ContainerConfig& config);

}
