cmake_minimum_required(VERSION 3.20)

project(PeerSync LANGUAGES CXX)

option(PEERSYNC_TESTS "Build PeerSync tests" ON)
option(PEERSYNC_USE_SANITIZERS "Build with Address and UndefinedBehavior sanitizers" ON)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Debug CACHE STRING "Build type" FORCE)
endif()

add_compile_options(-Wall -Wextra -Wpedantic)

if(PEERSYNC_USE_SANITIZERS AND CMAKE_BUILD_TYPE STREQUAL "Debug")
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
endif()

add_subdirectory(client)

enable_testing()