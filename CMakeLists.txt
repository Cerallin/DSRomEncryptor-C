cmake_minimum_required(VERSION 3.10)
project(DSRomEncryptor C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_EXTENSIONS ON)

set(CMAKE_C_FLAGS_RELEASE "-O2 -flto -DNDEBUG")
set(CMAKE_C_FLAGS_DEBUG "-g -O0 -Wall")
set(CMAKE_C_FLAGS_RELWITHDEBINFO "-g -O2 -Wall -DNDEBUG")

file(GLOB_RECURSE SOURCES
    src/*.c
)

add_executable(DSRomEncryptor ${SOURCES})

target_include_directories(DSRomEncryptor PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
