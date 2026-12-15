#include "test.h"

typedef struct aesgcm_ciphertext_max_length_test_s {
  const char* desc;
  uint32_t rs;
  size_t padLen;
  size_t plaintextLen;
  size_t maxCiphertextLen;
} aesgcm_ciphertext_max_length_test_t;

// At the minimum record size, each 19-byte record carries one data byte.
// The 18-byte trailer is one byte shorter than another full record.
#define ECE_TEST_MIN_WIRE_RS (ECE_AESGCM_MIN_RS + ECE_TAG_LENGTH)
#define ECE_TEST_MAX_FULL_RECORDS (SIZE_MAX / ECE_TEST_MIN_WIRE_RS)

static aesgcm_ciphertext_max_length_test_t
  aesgcm_ciphertext_max_length_tests[] = {
    {
      .desc = "Empty input",
      .rs = 5,
      .padLen = 0,
      .plaintextLen = 0,
      .maxCiphertextLen = 18,
    },
    {
      .desc = "Partial final record without a trailer",
      .rs = 5,
      .padLen = 1,
      .plaintextLen = 4,
      .maxCiphertextLen = 41,
    },
    {
      .desc = "Full final record followed by a trailer",
      .rs = 5,
      .padLen = 1,
      .plaintextLen = 5,
      .maxCiphertextLen = 60,
    },
    {
      .desc = "Record size below minimum",
      .rs = ECE_AESGCM_MIN_RS - 1,
      .padLen = 0,
      .plaintextLen = 1,
      .maxCiphertextLen = 0,
    },
    {
      .desc = "Largest record size",
      .rs = UINT32_MAX - ECE_TAG_LENGTH,
      .padLen = 0,
      .plaintextLen = 5,
      .maxCiphertextLen = 23,
    },
    {
      .desc = "Record size plus tag overflows",
      .rs = UINT32_MAX - ECE_TAG_LENGTH + 1,
      .padLen = 0,
      .plaintextLen = 5,
      .maxCiphertextLen = 0,
    },
    {
      .desc = "Plaintext plus padding overflows",
      .rs = 5,
      .padLen = 1,
      .plaintextLen = SIZE_MAX,
      .maxCiphertextLen = 0,
    },
    {
      .desc = "Largest ciphertext at minimum record size",
      .rs = ECE_AESGCM_MIN_RS,
      .padLen = 0,
      .plaintextLen = ECE_TEST_MAX_FULL_RECORDS - 1,
      .maxCiphertextLen = SIZE_MAX - (SIZE_MAX % ECE_TEST_MIN_WIRE_RS) - 1,
    },
    {
      .desc = "Trailer overflows",
      .rs = ECE_AESGCM_MIN_RS,
      .padLen = 0,
      .plaintextLen = ECE_TEST_MAX_FULL_RECORDS,
      .maxCiphertextLen = 0,
    },
    {
      .desc = "Records overflow without the trailer",
      .rs = ECE_AESGCM_MIN_RS,
      .padLen = 0,
      .plaintextLen = ECE_TEST_MAX_FULL_RECORDS + 1,
      .maxCiphertextLen = 0,
    },
};

typedef struct aesgcm_plaintext_max_length_test_s {
  const char* desc;
  uint32_t rs;
  size_t ciphertextLen;
  size_t maxPlaintextLen;
} aesgcm_plaintext_max_length_test_t;

// With rs = 5, a full record occupies 21 bytes and a trailer occupies 18.
static aesgcm_plaintext_max_length_test_t aesgcm_plaintext_max_length_tests[] =
  {
    {
      .desc = "Empty ciphertext",
      .rs = 5,
      .ciphertextLen = 0,
      .maxPlaintextLen = 0,
    },
    {
      .desc = "Shorter than a tag",
      .rs = 5,
      .ciphertextLen = 15,
      .maxPlaintextLen = 0,
    },
    {
      .desc = "One partial record",
      .rs = 5,
      .ciphertextLen = 20,
      .maxPlaintextLen = 4,
    },
    {
      .desc = "One full record",
      .rs = 5,
      .ciphertextLen = 21,
      .maxPlaintextLen = 5,
    },
    {
      .desc = "Partial final record without a trailer",
      .rs = 5,
      .ciphertextLen = 41,
      .maxPlaintextLen = 9,
    },
    {
      .desc = "Two full records followed by a trailer",
      .rs = 5,
      .ciphertextLen = 60,
      .maxPlaintextLen = 12,
    },
    {
      .desc = "Minimum record size",
      .rs = ECE_AESGCM_MIN_RS,
      .ciphertextLen = 19,
      .maxPlaintextLen = 3,
    },
    {
      .desc = "Record size below minimum",
      .rs = ECE_AESGCM_MIN_RS - 1,
      .ciphertextLen = 19,
      .maxPlaintextLen = 0,
    },
    {
      .desc = "Largest record size",
      .rs = UINT32_MAX - ECE_TAG_LENGTH,
      .ciphertextLen = 23,
      .maxPlaintextLen = 7,
    },
    {
      .desc = "Record size plus tag overflows",
      .rs = UINT32_MAX - ECE_TAG_LENGTH + 1,
      .ciphertextLen = 23,
      .maxPlaintextLen = 0,
    },
};

void
test_aesgcm_ciphertext_max_length(void) {
  size_t tests = sizeof(aesgcm_ciphertext_max_length_tests) /
                 sizeof(aesgcm_ciphertext_max_length_test_t);
  for (size_t i = 0; i < tests; i++) {
    aesgcm_ciphertext_max_length_test_t t =
      aesgcm_ciphertext_max_length_tests[i];

    size_t ciphertextLen =
      ece_aesgcm_ciphertext_max_length(t.rs, t.padLen, t.plaintextLen);
    ece_assert(ciphertextLen == t.maxCiphertextLen,
               "Got ciphertext max length %zu for `%s`; want %zu",
               ciphertextLen, t.desc, t.maxCiphertextLen);
  }
}

// The plaintext bounds exclude each record's tag but include its padding.
void
test_aesgcm_plaintext_max_length(void) {
  size_t tests = sizeof(aesgcm_plaintext_max_length_tests) /
                 sizeof(aesgcm_plaintext_max_length_test_t);
  for (size_t i = 0; i < tests; i++) {
    aesgcm_plaintext_max_length_test_t t = aesgcm_plaintext_max_length_tests[i];

    size_t plaintextLen =
      ece_aesgcm_plaintext_max_length(t.rs, t.ciphertextLen);
    ece_assert(plaintextLen == t.maxPlaintextLen,
               "Got plaintext max length %zu for `%s`; want %zu", plaintextLen,
               t.desc, t.maxPlaintextLen);
  }
}
