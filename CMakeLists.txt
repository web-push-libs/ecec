cmake_minimum_required(VERSION 3.18 FATAL_ERROR)
project(ece VERSION 0.9.2 LANGUAGES C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_EXTENSIONS OFF)
set(C_STANDARD_REQUIRED ON)

include(GNUInstallDirs)

find_package(OpenSSL 1.1.0 REQUIRED)

enable_testing()

set(ECE_SOURCES
  src/base64url.c
  src/encrypt.c
  src/decrypt.c
  src/keys.c
  src/params.c
  src/trailer.c)
add_library(ece ${ECE_SOURCES})
# Let downstream shared libraries link the static archive by default.
if(NOT DEFINED CMAKE_POSITION_INDEPENDENT_CODE)
  set_property(TARGET ece PROPERTY POSITION_INDEPENDENT_CODE ON)
endif()
# Bump `SOVERSION` only for ABI-incompatible changes to the shared library.
set_target_properties(ece PROPERTIES
  OUTPUT_NAME ece
  VERSION "${PROJECT_VERSION}"
  SOVERSION 0)
target_include_directories(ece
  PUBLIC $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>
  PUBLIC $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
  PUBLIC ${OPENSSL_INCLUDE_DIR})
target_link_libraries(ece
  PUBLIC ${OPENSSL_LIBRARIES})
if(DEFINED ENV{COVERAGE})
  target_compile_options(ece PUBLIC "-fprofile-arcs;-ftest-coverage")
  target_link_libraries(ece PUBLIC --coverage)
endif()

add_executable(ece-decrypt tool/decrypt.c)
set_target_properties(ece-decrypt PROPERTIES EXCLUDE_FROM_ALL 1)
target_include_directories(ece-decrypt PRIVATE tool)
target_link_libraries(ece-decrypt PRIVATE ece)

add_executable(ece-keygen tool/keygen.c)
set_target_properties(ece-keygen PROPERTIES EXCLUDE_FROM_ALL 1)
target_include_directories(ece-keygen PRIVATE tool)
target_link_libraries(ece-keygen PRIVATE ece)

add_executable(vapid tool/vapid.c)
set_target_properties(vapid PROPERTIES EXCLUDE_FROM_ALL 1)
target_include_directories(vapid PRIVATE tool)
target_link_libraries(vapid PRIVATE ece)

if(OPENSSL_VERSION VERSION_GREATER_EQUAL "3.0")
  # Silence deprecation warnings for OpenSSL 1.1.0 EC APIs in OpenSSL 3.0+.
  target_compile_definitions(ece PRIVATE OPENSSL_API_COMPAT=0x10100000L)
  target_compile_definitions(vapid PRIVATE OPENSSL_API_COMPAT=0x10100000L)
endif()

set(ECE_TEST_SOURCES
  test/decrypt/aes128gcm.c
  test/decrypt/aesgcm.c
  test/encrypt/aes128gcm.c
  test/encrypt/aesgcm.c
  test/length/aes128gcm.c
  test/length/aesgcm.c
  test/base64url.c
  test/e2e.c
  test/params.c
  test/test.c)
add_executable(ece-test ${ECE_TEST_SOURCES})
set_target_properties(ece-test PROPERTIES EXCLUDE_FROM_ALL 1)
target_include_directories(ece-test
  PRIVATE test)
target_link_libraries(ece-test
  PRIVATE ece)
add_test(NAME ece-test COMMAND ece-test)
add_custom_target(check COMMAND ${CMAKE_CTEST_COMMAND}
  -C $<CONFIG> --output-on-failure)
add_dependencies(check ece-test)
if(UNIX)
  add_test(NAME vapid-test COMMAND "${CMAKE_COMMAND}"
    "-DVAPID=$<TARGET_FILE:vapid>"
    -P "${CMAKE_CURRENT_SOURCE_DIR}/test/vapid.cmake")
  add_dependencies(check vapid)
endif()

if(MSVC)
  set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} /W4 /WX")
  target_compile_definitions(ece PUBLIC "_CRT_SECURE_NO_WARNINGS")
else()
  set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wall -pedantic -Werror")
  if(${CMAKE_C_COMPILER_ID} MATCHES "(Apple)?Clang")
    # GCC's `-Wconversion` reports too many false positives; Clang's is more
    # sophisticated.
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wconversion")
  endif()
endif()
