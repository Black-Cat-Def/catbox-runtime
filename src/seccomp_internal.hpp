#pragma once

#include "container.hpp"
#include <nlohmann/json.hpp>

namespace catbox {

OciSeccomp parse_seccomp_json_object(const nlohmann::json& seccomp_json);

}
