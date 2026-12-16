cmake_minimum_required(VERSION 3.20)
project(ece_install_test LANGUAGES C)

find_package(ece CONFIG REQUIRED PATHS "${ECE_TEST_PREFIX}" NO_DEFAULT_PATH)

add_executable(ece-install-test main.c)
target_link_libraries(ece-install-test PRIVATE ece::ece)

enable_testing()
add_test(NAME ece-install-test COMMAND ece-install-test)
