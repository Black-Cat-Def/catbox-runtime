cmake_minimum_required(VERSION 3.16)
project(catbox VERSION 0.2.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CATBOX_WARNING_FLAGS)
if (CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    list(APPEND CATBOX_WARNING_FLAGS
        -Wall
        -Wextra
        -Wpedantic
        -Wconversion
        -Wsign-conversion
        -Wshadow
    )
endif()

add_library(catbox_core STATIC
    src/capabilities.cpp
    src/cli.cpp
    src/cgroup.cpp
    src/oci.cpp
    src/seccomp.cpp
    src/sync.cpp
    src/telemetry.cpp
    src/isolation.cpp
)

target_include_directories(catbox_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_compile_definitions(catbox_core PUBLIC _GNU_SOURCE)
target_compile_options(catbox_core PRIVATE ${CATBOX_WARNING_FLAGS})

option(CATBOX_FETCH_NLOHMANN_JSON "Fetch nlohmann/json via FetchContent if not found locally" ON)

find_package(nlohmann_json 3.2.0 QUIET CONFIG)
if (nlohmann_json_FOUND)
    message(STATUS "nlohmann_json found via CMake config")
else()
    find_path(NLOHMANN_JSON_INCLUDE_DIR nlohmann/json.hpp)
    if (NLOHMANN_JSON_INCLUDE_DIR)
        add_library(nlohmann_json::nlohmann_json INTERFACE IMPORTED)
        set_target_properties(nlohmann_json::nlohmann_json PROPERTIES
            INTERFACE_INCLUDE_DIRECTORIES "${NLOHMANN_JSON_INCLUDE_DIR}"
        )
        message(STATUS "nlohmann_json header found in ${NLOHMANN_JSON_INCLUDE_DIR}")
    elseif (CATBOX_FETCH_NLOHMANN_JSON)
        include(FetchContent)
        if (POLICY CMP0135)
            cmake_policy(SET CMP0135 NEW)
        endif()
        set(JSON_BuildTests OFF CACHE INTERNAL "")
        set(JSON_Install OFF CACHE INTERNAL "")
        set(JSON_SystemInclude ON CACHE INTERNAL "")
        FetchContent_Declare(
            nlohmann_json
            URL https://github.com/nlohmann/json/releases/download/v3.11.3/json.tar.xz
            URL_HASH SHA256=d6c65aca6b1ed68e7a182f4757257b107ae403032760ed6ef121c9d55e81757d
        )
        FetchContent_MakeAvailable(nlohmann_json)
        message(STATUS "nlohmann_json v3.11.3 fetched via FetchContent")
    else()
        message(FATAL_ERROR "nlohmann/json not found (install nlohmann-json3-dev or enable CATBOX_FETCH_NLOHMANN_JSON)")
    endif()
endif()

target_link_libraries(catbox_core PUBLIC nlohmann_json::nlohmann_json)

option(CATBOX_REQUIRE_LIBCAP "Require libcap on Linux builds" ON)

find_package(PkgConfig QUIET)
if (PKG_CONFIG_FOUND)
    pkg_check_modules(LIBCAP QUIET IMPORTED_TARGET libcap)
endif()

if (LIBCAP_FOUND AND TARGET PkgConfig::LIBCAP)
    target_link_libraries(catbox_core PUBLIC PkgConfig::LIBCAP)
    target_compile_definitions(catbox_core PUBLIC HAVE_LIBCAP=1)
    message(STATUS "libcap found via pkg-config: capabilities support enabled")
else()
    find_library(CAP_LIB cap)
    find_path(CAP_INCLUDE_DIR sys/capability.h)
    if (CAP_LIB AND CAP_INCLUDE_DIR)
        target_link_libraries(catbox_core PUBLIC ${CAP_LIB})
        target_include_directories(catbox_core PUBLIC ${CAP_INCLUDE_DIR})
        target_compile_definitions(catbox_core PUBLIC HAVE_LIBCAP=1)
        message(STATUS "libcap found (${CAP_LIB}, ${CAP_INCLUDE_DIR}): capabilities support enabled")
    elseif (UNIX AND NOT APPLE AND CATBOX_REQUIRE_LIBCAP)
        message(FATAL_ERROR "libcap and <sys/capability.h> are required on Linux (install libcap-dev or disable CATBOX_REQUIRE_LIBCAP)")
    else()
        message(WARNING "libcap not found: runtime capabilities support is disabled")
    endif()
endif()

add_executable(catbox src/main.cpp)
target_link_libraries(catbox PRIVATE catbox_core)
target_compile_options(catbox PRIVATE ${CATBOX_WARNING_FLAGS})

include(GNUInstallDirs)
install(TARGETS catbox DESTINATION ${CMAKE_INSTALL_BINDIR})

option(CATBOX_BUILD_TESTS "Build unit tests with GoogleTest" ON)
option(CATBOX_FETCH_GTEST "Fetch GoogleTest via FetchContent if not found locally" ON)

if (CATBOX_BUILD_TESTS)
    enable_testing()
    find_package(GTest QUIET CONFIG)
    if (GTest_FOUND AND TARGET GTest::gtest_main)
        message(STATUS "GoogleTest found via CMake config")
    else()
        find_package(GTest QUIET)
        if (GTest_FOUND AND (TARGET GTest::gtest_main OR TARGET GTest::Main))
            message(STATUS "GoogleTest found via FindGTest module")
        elseif (CATBOX_FETCH_GTEST)
            include(FetchContent)
            if (POLICY CMP0135)
                cmake_policy(SET CMP0135 NEW)
            endif()
            set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
            set(BUILD_GMOCK OFF CACHE BOOL "" FORCE)
            set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
            FetchContent_Declare(
                googletest
                URL https://github.com/google/googletest/releases/download/v1.17.0/googletest-1.17.0.tar.gz
                URL_HASH SHA256=65fab701d9829d38cb77c14acdc431d2108bfdbf8979e40eb8ae567edf10b27c
            )
            FetchContent_MakeAvailable(googletest)
            if (TARGET gtest)
                get_target_property(CATBOX_GTEST_INC gtest INTERFACE_INCLUDE_DIRECTORIES)
                if (CATBOX_GTEST_INC)
                    set_target_properties(gtest PROPERTIES
                        INTERFACE_SYSTEM_INCLUDE_DIRECTORIES "${CATBOX_GTEST_INC}"
                    )
                endif()
            endif()
            message(STATUS "GoogleTest v1.17.0 fetched via FetchContent")
        else()
            message(FATAL_ERROR "GoogleTest not found (install libgtest-dev or enable CATBOX_FETCH_GTEST)")
        endif()
    endif()

    set(CATBOX_GTEST_MAIN_TARGET GTest::gtest_main)
    if (NOT TARGET GTest::gtest_main AND TARGET GTest::Main)
        set(CATBOX_GTEST_MAIN_TARGET GTest::Main)
    endif()

    add_executable(catbox_tests
        tests/cli_test.cpp
        tests/cgroup_telemetry_test.cpp
        tests/oci_test.cpp
        tests/security_isolation_test.cpp
    )
    target_include_directories(catbox_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
    target_link_libraries(catbox_tests PRIVATE catbox_core ${CATBOX_GTEST_MAIN_TARGET})
    target_compile_options(catbox_tests PRIVATE ${CATBOX_WARNING_FLAGS})

    include(GoogleTest)
    gtest_discover_tests(catbox_tests
        DISCOVERY_TIMEOUT 30
    )
endif()

option(CATBOX_ENABLE_LTO "Enable IPO/LTO for Release builds" ON)

if (CATBOX_ENABLE_LTO)
    include(CheckIPOSupported)
    check_ipo_supported(RESULT CATBOX_IPO_SUPPORTED OUTPUT CATBOX_IPO_ERROR)
    if (CATBOX_IPO_SUPPORTED)
        set(CATBOX_LTO_TARGETS catbox_core catbox)
        if (TARGET catbox_tests)
            list(APPEND CATBOX_LTO_TARGETS catbox_tests)
        endif()
        set_target_properties(${CATBOX_LTO_TARGETS} PROPERTIES
            INTERPROCEDURAL_OPTIMIZATION_RELEASE TRUE
            INTERPROCEDURAL_OPTIMIZATION_MINSIZEREL TRUE
        )
    else()
        message(STATUS "IPO/LTO is not supported: ${CATBOX_IPO_ERROR}")
    endif()
endif()
