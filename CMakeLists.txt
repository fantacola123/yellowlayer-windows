cmake_minimum_required(VERSION 3.18)

project(yellowlayer C)

set(CMAKE_C_STANDARD 11)

add_library(yellowlayer SHARED
        src/host.c
        src/mux.c
        src/client.c
        src/bundle.c
        src/control.c
        src/crypto.c
        src/aead.c
        mediator/mediator.c
        config.c
        nathole/nathole.c
        nathole/sigproto.c
        platform/os.c
        platform/android_jni.c
        protocols/amneziawg/awg_params.c
)

target_include_directories(yellowlayer PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${CMAKE_CURRENT_SOURCE_DIR}/mediator
)

target_compile_options(yellowlayer PRIVATE
        -O2
        -Wall
        -Wextra
)