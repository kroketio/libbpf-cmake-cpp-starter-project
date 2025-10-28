cmake_minimum_required(VERSION 3.15)

project(execsnoop VERSION 1.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED True)

# we generate our own libbpf pkgconfig, as the vendor supplied one does not handle custom prefix paths
set(LIBBPF_PREFIX "${CMAKE_CURRENT_SOURCE_DIR}/external/libbpf/src/output")
configure_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/cmake/libbpf.pc.in
    ${CMAKE_CURRENT_BINARY_DIR}/libbpf.pc
    @ONLY)

set(ENV{PKG_CONFIG_PATH} "${CMAKE_CURRENT_BINARY_DIR}:$ENV{PKG_CONFIG_PATH}")
find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBBPF REQUIRED libbpf)

message(STATUS "LIBBPF_INCLUDE_DIRS = ${LIBBPF_INCLUDE_DIRS}")
message(STATUS "LIBBPF_LIBRARIES  = ${LIBBPF_LIBRARIES}")
message(STATUS "LIBBPF_LDFLAGS  = ${LIBBPF_LDFLAGS}")

# copy structs.h to BINARY_DIR in a way where it also auto-updates when we modify it
add_custom_command(
    OUTPUT ${CMAKE_BINARY_DIR}/src/structs.h
    COMMAND ${CMAKE_COMMAND} -E copy
        ${CMAKE_SOURCE_DIR}/src/structs.h
        ${CMAKE_BINARY_DIR}/src/structs.h
    DEPENDS ${CMAKE_SOURCE_DIR}/src/structs.h
)
add_custom_target(copy_structs ALL
    DEPENDS ${CMAKE_CURRENT_BINARY_DIR}/src/structs.h
)

add_subdirectory(src/bpf)

add_executable(execsnoop src/main.cpp src/handler.c src/handler.h ${CMAKE_BINARY_DIR}/src/structs.h)

target_include_directories(execsnoop PRIVATE ${LIBBPF_INCLUDE_DIRS} ${CMAKE_BINARY_DIR}/src/bpf/)
target_link_options(execsnoop PRIVATE ${LIBBPF_LDFLAGS})
target_compile_options(execsnoop PRIVATE ${LIBBPF_CFLAGS_OTHER})

target_link_libraries(execsnoop PRIVATE
    ${LIBBPF_LIBRARIES}
    rt
    dl
    pthread
    m
    elf
    z)

add_dependencies(execsnoop copy_structs bpf_target)

add_custom_command(TARGET execsnoop POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
    ${CMAKE_BINARY_DIR}/src/bpf/execsnoop.bpf.o
    $<TARGET_FILE_DIR:execsnoop>/execsnoop.bpf.o
)

install(TARGETS execsnoop DESTINATION bin)