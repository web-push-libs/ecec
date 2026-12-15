#include "ece.h"
#include "fuzz.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void
ece_fuzz_base64url_decode(const char* input, size_t inputLen,
                          ece_base64url_decode_policy_t policy) {
  // Passing `0` for the output buffer length just returns the maximum
  // decoded size. Actual decoding can still reject the input as malformed;
  // it just won't write more bytes than the input.
  size_t requiredLen = ece_base64url_decode(input, inputLen, policy, NULL, 0);
  if (requiredLen > inputLen) {
    fprintf(stderr, "Got required length %zu; want at most %zu\n", requiredLen,
            inputLen);
    abort();
  }

  // Use actual allocations of each size (so that ASan can detect writes past
  // them), but allocate at least a 1-byte buffer (see the note about 0 above).
  const size_t capacities[] = {requiredLen ? requiredLen : 1,
                               requiredLen > 1 ? requiredLen - 1 : 2};
  for (size_t i = 0; i < sizeof(capacities) / sizeof(capacities[0]); i++) {
    size_t capacity = capacities[i];
    uint8_t* output = malloc(capacity);
    if (!output) {
      return;
    }
    size_t actualLen =
      ece_base64url_decode(input, inputLen, policy, output, capacity);
    free(output);
    if (actualLen && (actualLen != requiredLen || actualLen > capacity)) {
      fprintf(stderr, "Got decoded length %zu; want 0 or %zu, at most %zu\n",
              actualLen, requiredLen, capacity);
      abort();
    }
  }
}

static void
ece_fuzz_base64url_roundtrip(const uint8_t* input, size_t inputLen,
                             ece_base64url_encode_policy_t encodePolicy,
                             ece_base64url_decode_policy_t decodePolicy) {
  size_t encodedLen =
    ece_base64url_encode(input, inputLen, encodePolicy, NULL, 0);
  if (!encodedLen) {
    fputs("Got encoded length 0 for non-empty input; want > 0\n", stderr);
    abort();
  }

  char* encoded = malloc(encodedLen);
  uint8_t* decoded = malloc(inputLen);
  if (encoded && decoded) {
    if (ece_base64url_encode(input, inputLen, encodePolicy, encoded,
                             encodedLen) != encodedLen ||
        ece_base64url_decode(encoded, encodedLen, decodePolicy, decoded,
                             inputLen) != inputLen ||
        memcmp(input, decoded, inputLen)) {
      fputs("Wrong output for Base64url round trip\n", stderr);
      abort();
    }
  }
  free(decoded);
  free(encoded);
}

int
ece_fuzz_base64url(const uint8_t* data, size_t size) {
  const char* input = (const char*) data;
  ece_fuzz_base64url_decode(input, size, ECE_BASE64URL_REQUIRE_PADDING);
  ece_fuzz_base64url_decode(input, size, ECE_BASE64URL_IGNORE_PADDING);
  ece_fuzz_base64url_decode(input, size, ECE_BASE64URL_REJECT_PADDING);

  if (size) {
    ece_fuzz_base64url_roundtrip(data, size, ECE_BASE64URL_INCLUDE_PADDING,
                                 ECE_BASE64URL_REQUIRE_PADDING);
    ece_fuzz_base64url_roundtrip(data, size, ECE_BASE64URL_OMIT_PADDING,
                                 ECE_BASE64URL_REJECT_PADDING);
  }
  return 0;
}
