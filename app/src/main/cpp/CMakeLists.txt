cmake_minimum_required(VERSION 3.22)
project(aeadhook C ASM)

set(CMAKE_C_STANDARD 11)
add_compile_options(-O2 -fPIC -Wall -Wextra)

add_library(aeadhook SHARED
        aead_hook.c
        jni_bridge.c
        aead_trampoline.S)

find_library(ANDROID_LOG_LIB log)
target_link_libraries(aeadhook ${ANDROID_LOG_LIB})
