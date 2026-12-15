FROM ubuntu:24.04 AS build

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        clang-18 cmake libclang-rt-18-dev libssl-dev make \
    && rm -rf /var/lib/apt/lists/*

ENV CC=clang-18
WORKDIR /ecec

RUN --mount=type=bind,target=/ecec <<'EOF'
set -eu

triple=$("$CC" -print-effective-triple)
arch=${triple%%-*}
runtime=$("$CC" "-print-file-name=libclang_rt.fuzzer_no_main-$arch.a")
[ -f "$runtime" ] || exit 1

cmake -S . -B /build -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DECE_LIBFUZZER_ARCHIVE="$runtime"
cmake --build /build --parallel --target ece-fuzz
EOF

FROM gcr.io/distroless/cc-debian13:debug

COPY --from=build /build/ece-fuzz /usr/local/bin/ece-fuzz
COPY fuzz/corpus/ /corpus/
WORKDIR /artifacts

COPY <<'EOF' /usr/local/bin/ece-fuzz-entrypoint
if [ "$#" -eq 0 ]; then
  exec /usr/local/bin/ece-fuzz --list
fi

target=$1
shift
corpus="/corpus/$target"
if [ -d "$corpus" ]; then
  set -- "$corpus" "$@"
fi
exec /usr/local/bin/ece-fuzz "--target=$target" /artifacts "$@"
EOF

ENTRYPOINT ["/busybox/sh", "/usr/local/bin/ece-fuzz-entrypoint"]
