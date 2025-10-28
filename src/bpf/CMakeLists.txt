find_program(CLANG_EXECUTABLE clang REQUIRED)
find_program(BPTOOL_EXECUTABLE bpftool REQUIRED)

set(BPF_CFLAGS -O2 -g -Wall -Wno-unused-variable -target bpf -D__TARGET_ARCH_x86)

set(BPF_SRC ${CMAKE_CURRENT_BINARY_DIR}/execsnoop.bpf.c)
set(BPF_TMP_OBJ ${CMAKE_CURRENT_BINARY_DIR}/execsnoop.tmp.bpf.o)
set(BPF_OBJ ${CMAKE_CURRENT_BINARY_DIR}/execsnoop.bpf.o)
set(BPF_SKEL ${CMAKE_CURRENT_BINARY_DIR}/execsnoop.skel.h)

# copy execsnoop.bpf.c to BINARY_DIR in a way where it also auto-updates when we modify it
add_custom_command(
    OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/execsnoop.bpf.c
    COMMAND ${CMAKE_COMMAND} -E copy
        ${CMAKE_CURRENT_SOURCE_DIR}/execsnoop.bpf.c
        ${CMAKE_CURRENT_BINARY_DIR}/execsnoop.bpf.c
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/execsnoop.bpf.c
)
add_custom_target(copy_execsnoop_bpf ALL
    DEPENDS ${CMAKE_CURRENT_BINARY_DIR}/execsnoop.bpf.c
)

# get clang resource location
execute_process(
    COMMAND ${CLANG_EXECUTABLE} -print-resource-dir
    OUTPUT_VARIABLE CLANG_RESOURCE_DIR
    OUTPUT_STRIP_TRAILING_WHITESPACE
)

add_custom_command(
    OUTPUT ${BPF_TMP_OBJ}
    COMMAND ${CLANG_EXECUTABLE} ${BPF_CFLAGS}
    -I${CMAKE_SOURCE_DIR}/external/libbpf/include/uapi
    -I${CMAKE_SOURCE_DIR}/external/vmlinux.h/include/x86/
    -I${CMAKE_SOURCE_DIR}/external/blazesym/capi/include
    -I${CMAKE_BINARY_DIR}/src/
    -idirafter ${CLANG_RESOURCE_DIR}/include
    -idirafter /usr/local/include
    -idirafter /usr/include/x86_64-linux-gnu
    -idirafter /usr/include
    -c ${BPF_SRC} -o ${BPF_TMP_OBJ}
    DEPENDS copy_execsnoop_bpf ${BPF_SRC} ${CMAKE_SOURCE_DIR}/external/vmlinux.h/include/x86/vmlinux.h
)

add_custom_command(
    OUTPUT ${BPF_OBJ}
    COMMAND ${BPTOOL_EXECUTABLE} gen object ${BPF_OBJ} ${BPF_TMP_OBJ}
    DEPENDS ${BPF_TMP_OBJ}
)

add_custom_command(
    OUTPUT ${BPF_SKEL}
    COMMAND ${BPTOOL_EXECUTABLE} gen skeleton ${BPF_OBJ} > ${BPF_SKEL}
    DEPENDS ${BPF_OBJ}
)

add_custom_target(bpf_target ALL DEPENDS ${BPF_SKEL} always_rebuild)

# always recompile the bpf target
add_custom_command(OUTPUT always_rebuild
        COMMAND ${CMAKE_COMMAND} -E echo "Forcing rebuild of bpf_target"
        COMMENT "Triggering rebuild"
)