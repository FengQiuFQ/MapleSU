cmake_minimum_required(VERSION 3.22)
project(maplesu_ultra_first_stage LANGUAGES C CXX)

set(MSU_WORK_LAYOUT_SOURCES
    work_layout.cpp
    work_layout_loader.c
    ../../policy/kernel_layout.cpp
)

if(ANDROID)
    if(NOT ANDROID_ABI STREQUAL "arm64-v8a")
        message(FATAL_ERROR "maplesu-ultra-init requires Android arm64-v8a")
    endif()
    add_executable(maplesu-ultra-init
        main.c
        handoff.c
        legacy_direct_bind.c
        legacy_direct_loader.c
        ${MSU_WORK_LAYOUT_SOURCES}
    )
    target_compile_features(maplesu-ultra-init PRIVATE c_std_11 cxx_std_17)
    target_compile_options(maplesu-ultra-init PRIVATE -Os -ffunction-sections -fdata-sections -Wall -Wextra -Werror)
    target_link_options(maplesu-ultra-init PRIVATE -static -Wl,--no-undefined -Wl,--gc-sections -Wl,-s -Wl,-z,max-page-size=65536)
endif()
