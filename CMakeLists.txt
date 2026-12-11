cmake_minimum_required(VERSION 3.22.1)
project("thunder_native")

enable_language(ASM)

set(NATIVE_SRCS thunder_native.cpp)
if(${ANDROID_ABI} STREQUAL "arm64-v8a")
    list(APPEND NATIVE_SRCS thunder_syscall_arm64.S)
endif()

add_library(thunder_native SHARED ${NATIVE_SRCS})
target_compile_options(thunder_native PRIVATE -O2 -fvisibility=hidden -fstack-protector-strong)
find_library(log-lib log)
target_link_libraries(thunder_native ${log-lib})
