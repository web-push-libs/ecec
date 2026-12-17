install(TARGETS ece EXPORT eceTargets)
install(FILES include/ece.h TYPE INCLUDE)

include(CMakePackageConfigHelpers)

set(ECE_CMAKE_DIR "${CMAKE_INSTALL_LIBDIR}/cmake/ece")
install(EXPORT eceTargets NAMESPACE ece:: DESTINATION "${ECE_CMAKE_DIR}")

# Keep the generated package config out of the build root,
# where `find_package(ece)` could find it without the
# accompanying `eceTargets.cmake`.
set(ECE_PACKAGE_DIR "${CMAKE_CURRENT_BINARY_DIR}/package")
get_target_property(ECE_LIBRARY_TYPE ece TYPE)
configure_file(
  cmake/eceConfig.cmake.in "${ECE_PACKAGE_DIR}/eceConfig.cmake"
  @ONLY)
write_basic_package_version_file(
  "${ECE_PACKAGE_DIR}/eceConfigVersion.cmake"
  COMPATIBILITY SameMajorVersion)
install(
  FILES "${ECE_PACKAGE_DIR}/eceConfig.cmake"
  "${ECE_PACKAGE_DIR}/eceConfigVersion.cmake"
  DESTINATION "${ECE_CMAKE_DIR}")

# Derive the install prefix relative to pkg-config's `${pcfiledir}`
# so that `ece.pc` stays relocatable with `cmake --install --prefix`.
cmake_path(
  RELATIVE_PATH CMAKE_INSTALL_PREFIX
  BASE_DIRECTORY "${CMAKE_INSTALL_FULL_LIBDIR}/pkgconfig"
  OUTPUT_VARIABLE ECE_PC_PREFIX)
foreach(dir LIBDIR INCLUDEDIR)
  set(ECE_PC_${dir} "\${prefix}")
  cmake_path(APPEND ECE_PC_${dir} "${CMAKE_INSTALL_${dir}}")
endforeach()

# Static builds need libcrypto even without `pkg-config --static`.
# For shared builds, use `Requires.private` so that `--static` will
# still work if a static archive is installed alongside the shared library.
# This requires `libcrypto.pc` for `--cflags` and `--exists`, but
# avoids adding `-lcrypto` to `pkg-config --libs ece`.
if(ECE_LIBRARY_TYPE STREQUAL "STATIC_LIBRARY")
  set(ECE_PC_REQUIRES "Requires")
else()
  set(ECE_PC_REQUIRES "Requires.private")
endif()

# Expand CMake variables at configure time, preserving pkg-config's
# `${...}` references. Evaluate generator expressions per configuration.
configure_file(cmake/ece.pc.in ece.pc.gen @ONLY)
set(ECE_PC_FILE "${CMAKE_CURRENT_BINARY_DIR}/$<CONFIG>/ece.pc")
file(
  GENERATE
  OUTPUT "${ECE_PC_FILE}"
  INPUT "${CMAKE_CURRENT_BINARY_DIR}/ece.pc.gen")

# Match the package name to the linker name, so that builds with
# different postfixes (e.g., `ece` and `eced`) can share
# the same install prefix.
install(
  FILES "${ECE_PC_FILE}"
  DESTINATION "${CMAKE_INSTALL_LIBDIR}/pkgconfig"
  RENAME "$<TARGET_LINKER_FILE_BASE_NAME:ece>.pc")
