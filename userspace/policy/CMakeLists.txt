cmake_minimum_required(VERSION 3.22)
project(maplesu_policy LANGUAGES C CXX)
set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)

include(CheckSymbolExists)
set(CMAKE_REQUIRED_DEFINITIONS -D_GNU_SOURCE)
check_symbol_exists(reallocarray "stdlib.h;malloc.h" MAPLESU_HAVE_REALLOCARRAY)
unset(CMAKE_REQUIRED_DEFINITIONS)

set(SELINUX_SOURCE "${CMAKE_CURRENT_SOURCE_DIR}/../../third_party/libsepol" CACHE PATH "Pinned libsepol source")
file(GLOB SEPOL_SOURCES CONFIGURE_DEPENDS "${SELINUX_SOURCE}/src/*.c")
add_library(maplesu_sepol STATIC ${SEPOL_SOURCES})
target_include_directories(maplesu_sepol PUBLIC "${SELINUX_SOURCE}/include" PRIVATE "${SELINUX_SOURCE}/src")
target_compile_definitions(maplesu_sepol PRIVATE _GNU_SOURCE)
if(MAPLESU_HAVE_REALLOCARRAY)
    target_compile_definitions(maplesu_sepol PRIVATE HAVE_REALLOCARRAY=1)
endif()
target_compile_options(maplesu_sepol PRIVATE -Wno-unused-result "$<$<CONFIG:Release>:-g0>")

add_executable(maplesu-policy
    src/main.cpp
    src/selinux_status_hide.cpp
    src/ksu_manager_fd.cpp
    src/boot_sdk_control.cpp
    src/boot_sdk_layout.cpp
    src/sepolicy.cpp
    ../runtime/ultra/policy/module_policy_config.cpp
    ../runtime/ultra/policy/kernel_layout.cpp
    ../runtime/ultra/policy/selinux_status_layout.cpp)
target_include_directories(maplesu-policy PRIVATE
    src
    ../runtime/ultra/policy
    ../../kernel/include
    ../../kernel/normal)

set(MAPLESU_POLICY_HOOK_BUNDLE_SOURCE "" CACHE FILEPATH "Generated Hook policy bundles")
if(MAPLESU_POLICY_HOOK_BUNDLE_SOURCE)
    if(NOT EXISTS "${MAPLESU_POLICY_HOOK_BUNDLE_SOURCE}")
        message(FATAL_ERROR "Policy hook bundle source is missing: ${MAPLESU_POLICY_HOOK_BUNDLE_SOURCE}")
    endif()
    target_sources(maplesu-policy PRIVATE
        src/policy_hook_loader.cpp
        ../runtime/ultra/policy/kernel_payload.cpp
        ../runtime/ultra/policy/kernel_payload_loader.cpp
        ../runtime/ultra/policy/kernel_payload_metadata.cpp
        ../runtime/ultra/policy/kernel_payload_hook.cpp
        "${MAPLESU_POLICY_HOOK_BUNDLE_SOURCE}")
    target_compile_features(maplesu-policy PRIVATE cxx_std_20)
    target_compile_definitions(maplesu-policy PRIVATE MAPLESU_POLICY_HOOK_BACKEND=1)
    target_link_libraries(maplesu-policy PRIVATE z)
endif()

add_executable(maplesu-module-policy-config-tests
    tests/module_policy_config_tests.cpp
    ../runtime/ultra/policy/module_policy_config.cpp)
target_include_directories(maplesu-module-policy-config-tests PRIVATE ../runtime/ultra/policy)
target_compile_options(maplesu-module-policy-config-tests PRIVATE -Wall -Wextra -Werror -UNDEBUG)

add_executable(maplesu-policy-tests
    tests/policy_tests.cpp
    src/ksu_manager_fd.cpp
    src/selinux_status_hide.cpp
    src/sepolicy.cpp
    ../runtime/ultra/policy/module_policy_config.cpp
    ../runtime/ultra/policy/kernel_layout.cpp
    ../runtime/ultra/policy/selinux_status_layout.cpp)

foreach(target maplesu-policy maplesu-policy-tests)
    target_include_directories(${target} PRIVATE src ../runtime/ultra/policy ../../kernel/include ../../kernel/normal)
    target_link_libraries(${target} PRIVATE maplesu_sepol)
    target_compile_options(${target} PRIVATE -Wall -Wextra -Werror "$<$<CONFIG:Release>:-g0>")
    if(ANDROID)
        target_link_options(${target} PRIVATE -Wl,-z,max-page-size=16384)
    endif()
endforeach()
