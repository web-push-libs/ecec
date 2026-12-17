# This CMake script tests installing and linking the library. Run it like
# `cmake [-DBUILD_SHARED_LIBS=ON] [-DTEST_PKG_CONFIG=ON] -P
# test/install/check.cmake`.

cmake_minimum_required(VERSION 3.20)

option(BUILD_SHARED_LIBS "Build a shared library instead of a static archive"
       OFF)
option(TEST_PKG_CONFIG "Test using `pkg-config` to link the library" OFF)

cmake_path(SET source_dir NORMALIZE "${CMAKE_CURRENT_LIST_DIR}/../..")
string(RANDOM LENGTH 10 suffix)
cmake_path(
  APPEND source_dir build "install-test-${suffix}"
  OUTPUT_VARIABLE work_dir)
cmake_path(APPEND work_dir build OUTPUT_VARIABLE build_dir)
cmake_path(APPEND work_dir unused OUTPUT_VARIABLE unused_prefix)
cmake_path(APPEND work_dir install OUTPUT_VARIABLE prefix)
cmake_path(APPEND work_dir consumer OUTPUT_VARIABLE consumer_dir)
cmake_path(APPEND prefix lib OUTPUT_VARIABLE lib_dir)
cmake_path(APPEND lib_dir pkgconfig OUTPUT_VARIABLE pkg_config_dir)
cmake_path(APPEND pkg_config_dir ece.pc OUTPUT_VARIABLE pc_file)

# Configure the build with one installation directory (`unused_prefix`),
# then install the library into a different directory (`prefix`)
# to test relocatability.
message(STATUS "Testing installed package in ${work_dir}")
execute_process(
  COMMAND
    "${CMAKE_COMMAND}" -S "${source_dir}" -B "${build_dir}"
    -DCMAKE_BUILD_TYPE=Release "-DBUILD_SHARED_LIBS=${BUILD_SHARED_LIBS}"
    "-DCMAKE_INSTALL_PREFIX=${unused_prefix}" -DCMAKE_INSTALL_LIBDIR=lib
  COMMAND_ERROR_IS_FATAL ANY)
execute_process(
  COMMAND
    "${CMAKE_COMMAND}" --build "${build_dir}" --config Release --target ece
    --parallel
  COMMAND_ERROR_IS_FATAL ANY)
execute_process(
  COMMAND
    "${CMAKE_COMMAND}" -E env --unset=DESTDIR --unset=CMAKE_INSTALL_MODE
    "${CMAKE_COMMAND}" --install "${build_dir}" --config Release --prefix
    "${prefix}"
  COMMAND_ERROR_IS_FATAL ANY)
if(NOT EXISTS "${pc_file}")
  message(FATAL_ERROR "Missing package metadata: ${pc_file}")
endif()

# Build and test the consumer program with CMake.
function(test_cmake)
  message(STATUS "Testing CMake consumer")
  execute_process(
    COMMAND
      "${CMAKE_COMMAND}" -S "${CMAKE_CURRENT_LIST_DIR}" -B "${consumer_dir}"
      -DCMAKE_BUILD_TYPE=Release "-DECE_TEST_PREFIX=${prefix}"
    COMMAND_ERROR_IS_FATAL ANY)
  execute_process(
    COMMAND
      "${CMAKE_COMMAND}" --build "${consumer_dir}" --config Release --parallel
    COMMAND_ERROR_IS_FATAL ANY)
  if(WIN32)
    cmake_path(APPEND prefix bin OUTPUT_VARIABLE bin_dir)
    set(ENV{PATH} "${bin_dir};$ENV{PATH}")
  endif()
  execute_process(
    COMMAND
      "${CMAKE_CTEST_COMMAND}" --test-dir "${consumer_dir}" -C Release
      --output-on-failure
    COMMAND_ERROR_IS_FATAL ANY)
endfunction()

# Build and test the same consumer with `pkg-config`.
function(test_pkg_config name)
  message(STATUS "Testing `${name}` consumer")
  execute_process(
    COMMAND pkg-config ${ARGN} --cflags --libs ece
    OUTPUT_VARIABLE flags
    COMMAND_ERROR_IS_FATAL ANY)
  separate_arguments(flags UNIX_COMMAND "${flags}")
  cmake_path(APPEND work_dir "${name}-consumer" OUTPUT_VARIABLE executable)
  execute_process(
    COMMAND
      ${compiler} "${consumer_source}" -o "${executable}"
      "-Wl,-rpath,${lib_dir}" ${flags}
    COMMAND_ERROR_IS_FATAL ANY)
  execute_process(COMMAND "${executable}" COMMAND_ERROR_IS_FATAL ANY)
endfunction()

test_cmake()

if(TEST_PKG_CONFIG)
  cmake_path(
    APPEND CMAKE_CURRENT_LIST_DIR main.c
    OUTPUT_VARIABLE consumer_source)
  set(compiler cc)
  if(DEFINED ENV{CC})
    separate_arguments(compiler UNIX_COMMAND "$ENV{CC}")
  endif()
  set(ENV{PKG_CONFIG_PATH} "${pkg_config_dir}:$ENV{PKG_CONFIG_PATH}")
  test_pkg_config(pkg-config)
  if(NOT BUILD_SHARED_LIBS)
    test_pkg_config(pkg-config-static --static)
  endif()
endif()

file(REMOVE_RECURSE "${work_dir}")
