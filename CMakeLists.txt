cmake_minimum_required(VERSION 3.16)
project(catbox VERSION 0.1.0 LANGUAGES CXX)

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
    src/cli.cpp
    src/cgroup.cpp
    src/sync.cpp
    src/isolation.cpp
)

target_include_directories(catbox_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_compile_definitions(catbox_core PUBLIC _GNU_SOURCE)
target_compile_options(catbox_core PRIVATE ${CATBOX_WARNING_FLAGS})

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
    else()
        message(STATUS "libcap not found (both libcap and <sys/capability.h> are required for Stage 3)")
    endif()
endif()

add_executable(catbox src/main.cpp)
target_link_libraries(catbox PRIVATE catbox_core)
target_compile_options(catbox PRIVATE ${CATBOX_WARNING_FLAGS})

include(GNUInstallDirs)
install(TARGETS catbox DESTINATION ${CMAKE_INSTALL_BINDIR})

option(CATBOX_BUILD_TESTS "Build unit tests" ON)
if (CATBOX_BUILD_TESTS)
    enable_testing()
    add_executable(catbox_tests tests/catbox_tests.cpp)
    target_link_libraries(catbox_tests PRIVATE catbox_core)
    target_compile_options(catbox_tests PRIVATE ${CATBOX_WARNING_FLAGS})
    add_test(NAME catbox_unit_tests COMMAND catbox_tests)
endif()
