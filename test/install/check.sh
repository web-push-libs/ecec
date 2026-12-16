#!/bin/sh

# Requires CMake, a C compiler, `pkg-config`, and OpenSSL development headers.
# Set the `CC`, `PKG_CONFIG_PATH`, and `OPENSSL_ROOT_DIR` environment variables
# accordingly.

set -ef

extra_cmake_flags=
extra_pkg_config_flags=

mode=${1:-static}
case "$mode" in
  shared) extra_cmake_flags=-DBUILD_SHARED_LIBS=ON ;;
  static) ;;
  static-pkg-config) extra_pkg_config_flags=--static ;;
  *) printf 'usage: %s [shared | static | static-pkg-config]\n' "$0" >&2; exit 2 ;;
esac

test_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
source_dir=$(CDPATH= cd -- "$test_dir/../.." && pwd)
work_dir=$(mktemp -d "${TMPDIR:-/tmp}/ece-install.XXXXXXXX")
trap 'rm -rf -- "$work_dir"' EXIT
trap 'exit 1' HUP INT TERM
prefix="$work_dir/install"
lib_dir="$prefix/lib"

printf 'Testing installed package...\n'
cmake -S "$source_dir" -B "$work_dir/build" \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX="$work_dir/unused" -DCMAKE_INSTALL_LIBDIR=lib \
  ${extra_cmake_flags:+"$extra_cmake_flags"}
cmake --build "$work_dir/build" --config Release --target ece --parallel
DESTDIR= cmake --install "$work_dir/build" --config Release --prefix "$prefix"
if [ ! -f "$lib_dir/pkgconfig/ece.pc" ]; then
  printf 'Missing package metadata: `%s/pkgconfig/ece.pc`\n' "$lib_dir" >&2
  exit 1
fi

cmake -S "$test_dir" -B "$work_dir/consumer" \
  -DECE_TEST_PREFIX="$prefix" -DCMAKE_BUILD_TYPE=Release
cmake --build "$work_dir/consumer" --config Release --parallel
ctest --test-dir "$work_dir/consumer" -C Release --output-on-failure

flags=$(PKG_CONFIG_PATH="$lib_dir/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}" \
  pkg-config ${extra_pkg_config_flags:+"$extra_pkg_config_flags"} --cflags --libs ece)
# `xargs` handles quotes and escapes in `flags` so that
# they're forwarded correctly to the compiler.
printf '%s\n' "$flags" | xargs ${CC:-cc} "$test_dir/main.c" \
  -o "$work_dir/pkg-config-consumer" "-Wl,-rpath,$lib_dir"
"$work_dir/pkg-config-consumer"

printf 'OK\n'
