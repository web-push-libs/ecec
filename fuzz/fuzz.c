#include "fuzz.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int (*ece_fuzz_callback_t)(const uint8_t*, size_t);

typedef struct ece_fuzz_target_s {
  const char* name;
  ece_fuzz_callback_t callback;
} ece_fuzz_target_t;

static const ece_fuzz_target_t targets[] = {
  {"headers", ece_fuzz_headers},
  {"base64url", ece_fuzz_base64url},
  {"payload", ece_fuzz_payload},
  {"roundtrip", ece_fuzz_roundtrip},
};

int
LLVMFuzzerRunDriver(int* argc, char*** argv, ece_fuzz_callback_t callback);

int
main(int argc, char** argv) {
  // libFuzzer ignores arguments starting with `--`, so we can forward `argv`
  // unchanged to `LLVMFuzzerRunDriver` and preserve our options for, e.g.,
  // workers spawned by `-jobs`.

  if (argc == 2 && !strcmp(argv[1], "--list")) {
    for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); i++) {
      puts(targets[i].name);
    }
    return EXIT_SUCCESS;
  }

  const char targetPrefix[] = "--target=";
  if (argc > 1 && !strncmp(argv[1], targetPrefix, sizeof(targetPrefix) - 1)) {
    const char* name = argv[1] + sizeof(targetPrefix) - 1;
    for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); i++) {
      if (!strcmp(name, targets[i].name)) {
        return LLVMFuzzerRunDriver(&argc, &argv, targets[i].callback);
      }
    }
    fprintf(stderr, "ece-fuzz: unknown fuzz target: %s\n", name);
    return EXIT_FAILURE;
  }

  fprintf(stderr, "usage: ece-fuzz (--list | --target=NAME ...)\n");
  return EXIT_FAILURE;
}
