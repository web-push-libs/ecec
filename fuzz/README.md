# Fuzzing

This directory contains a [libFuzzer](https://llvm.org/docs/LibFuzzer.html) harness for **ecec**, and a Docker setup for running it in a Linux container.

## In a container

From the repository root, build the Docker image:

```shell
docker build --file fuzz/Dockerfile --tag ecec-fuzz .
```

> [!IMPORTANT]
> Make sure to rebuild after changing the source.

To list the fuzz targets:

```shell
docker run --rm ecec-fuzz
```

To run a target, with [additional options](https://llvm.org/docs/LibFuzzer.html#options):

```shell
docker run --rm ecec-fuzz headers -max_total_time=30
```

All targets run with ASan and UBSan.

## On the host

> [!CAUTION]
> The ASan runtime bundled with older versions of Xcode and LLVM can [deadlock at startup](https://github.com/llvm/llvm-project/issues/200447) on macOS 26.4+. To avoid this, build the harness with Xcode 26.4+ or LLVM 22.1.3+, or use Docker.

If you have compatible versions of Clang and libFuzzer installed, you can also build and run the harness on your host. From the repository root, run:

```shell
cmake -S . -B build/fuzz -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_C_COMPILER=/path/to/clang \
  -DECE_LIBFUZZER_ARCHIVE=/path/to/libfuzzer-no-main.a
cmake --build build/fuzz --target ece-fuzz
```

> [!NOTE]
> Set `ECE_LIBFUZZER_ARCHIVE` to the [no-main version of libFuzzer](https://llvm.org/docs/LibFuzzer.html#using-libfuzzer-as-a-library) for your host platform and architecture. If CMake can't find OpenSSL, you'll also need to set `OPENSSL_ROOT_DIR`.

To list the targets:

```shell
./build/fuzz/ece-fuzz --list
```

To run a target:

```shell
mkdir -p build/fuzz/artifacts
./build/fuzz/ece-fuzz --target=headers -max_total_time=30 \
  build/fuzz/artifacts fuzz/corpus/headers
```
