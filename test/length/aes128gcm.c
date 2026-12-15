#include "test.h"

typedef struct aes128gcm_payload_max_length_test_s {
  const char* desc;
  uint32_t rs;
  size_t padLen;
  size_t plaintextLen;
  size_t maxPayloadLen;
} aes128gcm_payload_max_length_test_t;

// At the minimum record size, each 18-byte record carries one data byte.
#define ECE_TEST_CIPHERTEXT_LIMIT                                              \
  (SIZE_MAX - ECE_AES128GCM_HEADER_LENGTH - ECE_AES128GCM_MAX_KEY_ID_LENGTH)
#define ECE_TEST_MAX_PLAINTEXT_LEN                                             \
  (ECE_TEST_CIPHERTEXT_LIMIT / ECE_AES128GCM_MIN_RS)

static aes128gcm_payload_max_length_test_t
  aes128gcm_payload_max_length_tests[] = {
    {
      .desc = "Empty input",
      .rs = 20,
      .padLen = 0,
      .plaintextLen = 0,
      .maxPayloadLen = 0,
    },
    {
      .desc = "Partial final record",
      .rs = 20,
      .padLen = 1,
      .plaintextLen = 4,
      .maxPayloadLen = 315,
    },
    {
      .desc = "Full final record",
      .rs = 20,
      .padLen = 1,
      .plaintextLen = 5,
      .maxPayloadLen = 316,
    },
    {
      .desc = "Record size below minimum",
      .rs = ECE_AES128GCM_MIN_RS - 1,
      .padLen = 0,
      .plaintextLen = 1,
      .maxPayloadLen = 0,
    },
    {
      .desc = "Plaintext plus padding overflows",
      .rs = 20,
      .padLen = 1,
      .plaintextLen = SIZE_MAX,
      .maxPayloadLen = 0,
    },
    {
      .desc = "Largest payload at minimum record size",
      .rs = ECE_AES128GCM_MIN_RS,
      .padLen = 0,
      .plaintextLen = ECE_TEST_MAX_PLAINTEXT_LEN,
      .maxPayloadLen =
        SIZE_MAX - (ECE_TEST_CIPHERTEXT_LIMIT % ECE_AES128GCM_MIN_RS),
    },
    {
      .desc = "Header overflows",
      .rs = ECE_AES128GCM_MIN_RS,
      .padLen = 0,
      .plaintextLen = ECE_TEST_MAX_PLAINTEXT_LEN + 1,
      .maxPayloadLen = 0,
    },
    {
      .desc = "Records overflow without the header",
      .rs = ECE_AES128GCM_MIN_RS,
      .padLen = 0,
      .plaintextLen = SIZE_MAX / ECE_AES128GCM_MIN_RS + 1,
      .maxPayloadLen = 0,
    },
};

typedef struct aes128gcm_plaintext_max_length_test_s {
  const char* desc;
  const uint8_t* payload;
  size_t payloadLen;
  size_t maxPlaintextLen;
} aes128gcm_plaintext_max_length_test_t;

static const uint8_t noKeyId[ECE_AES128GCM_HEADER_LENGTH + 18] = {
  [ECE_SALT_LENGTH + 3] = ECE_AES128GCM_MIN_RS,
};

// A three-byte key ID followed by two 20-byte records.
#define ECE_TEST_HEADER_LENGTH (ECE_AES128GCM_HEADER_LENGTH + 3)
static const uint8_t withKeyId[ECE_TEST_HEADER_LENGTH + 40] = {
  [ECE_SALT_LENGTH + 3] = 20, 3, 'k', 'e', 'y',
};

static aes128gcm_plaintext_max_length_test_t
  aes128gcm_plaintext_max_length_tests[] = {
    {
      .desc = "Short header",
      .payload = noKeyId,
      .payloadLen = ECE_AES128GCM_HEADER_LENGTH - 1,
      .maxPlaintextLen = 0,
    },
    {
      .desc = "Missing ciphertext",
      .payload = withKeyId,
      .payloadLen = ECE_TEST_HEADER_LENGTH,
      .maxPlaintextLen = 0,
    },
    {
      .desc = "Shorter than a tag",
      .payload = withKeyId,
      .payloadLen = ECE_TEST_HEADER_LENGTH + 15,
      .maxPlaintextLen = 0,
    },
    {
      .desc = "Minimum record without a key ID",
      .payload = noKeyId,
      .payloadLen = sizeof(noKeyId),
      .maxPlaintextLen = 2,
    },
    {
      .desc = "One full record",
      .payload = withKeyId,
      .payloadLen = ECE_TEST_HEADER_LENGTH + 20,
      .maxPlaintextLen = 4,
    },
    {
      .desc = "Partial final record",
      .payload = withKeyId,
      .payloadLen = ECE_TEST_HEADER_LENGTH + 39,
      .maxPlaintextLen = 7,
    },
    {
      .desc = "Two full records",
      .payload = withKeyId,
      .payloadLen = sizeof(withKeyId),
      .maxPlaintextLen = 8,
    },
};

void
test_aes128gcm_payload_max_length(void) {
  size_t tests = sizeof(aes128gcm_payload_max_length_tests) /
                 sizeof(aes128gcm_payload_max_length_test_t);
  for (size_t i = 0; i < tests; i++) {
    aes128gcm_payload_max_length_test_t t =
      aes128gcm_payload_max_length_tests[i];

    size_t payloadLen =
      ece_aes128gcm_payload_max_length(t.rs, t.padLen, t.plaintextLen);
    ece_assert(payloadLen == t.maxPayloadLen,
               "Got payload max length %zu for `%s`; want %zu", payloadLen,
               t.desc, t.maxPayloadLen);
  }
}

// The plaintext bounds exclude each record's tag but include its padding.
void
test_aes128gcm_plaintext_max_length(void) {
  size_t tests = sizeof(aes128gcm_plaintext_max_length_tests) /
                 sizeof(aes128gcm_plaintext_max_length_test_t);
  for (size_t i = 0; i < tests; i++) {
    aes128gcm_plaintext_max_length_test_t t =
      aes128gcm_plaintext_max_length_tests[i];

    size_t plaintextLen =
      ece_aes128gcm_plaintext_max_length(t.payload, t.payloadLen);
    ece_assert(plaintextLen == t.maxPlaintextLen,
               "Got plaintext max length %zu for `%s`; want %zu", plaintextLen,
               t.desc, t.maxPlaintextLen);
  }
}
