cmake_minimum_required(VERSION 3.22.1)
project(maplesu_jni LANGUAGES C CXX)

find_package(cxx QUIET CONFIG)
if(cxx_FOUND)
    link_libraries(cxx::cxx)
endif()

find_library(log-lib log)

add_library(maplesu_ksu SHARED jni.cc ksu.cc)
target_include_directories(maplesu_ksu PRIVATE . "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../kernel/normal")
target_compile_definitions(maplesu_ksu PRIVATE KSU_MANAGER_GEN=2)
target_link_libraries(maplesu_ksu ${log-lib})

add_library(adbroot SHARED adbroot.cc)
target_link_libraries(adbroot ${log-lib})

add_library(maplesu_l3_su SHARED maplesu_su.c)
target_compile_options(maplesu_l3_su PRIVATE -O2 -Wall -Wextra -Werror -fvisibility=hidden)
target_link_options(maplesu_l3_su PRIVATE -Wl,-z,max-page-size=16384 -Wl,--no-undefined)
