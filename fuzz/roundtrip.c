#include "ece.h"
#include "fuzz.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Fixed test keys, authentication secret, and salt from the Web Push vector
// in `test/{decrypt, encrypt}/aes128gcm.c`.
static const uint8_t rawSenderPrivKey[ECE_WEBPUSH_PRIVATE_KEY_LENGTH] =
  "\xc9\xf5\x8f\x89\x81\x3e\x9f\x8e\x87\x2e\x71\xf4\x2a\xa6\x4e\x17"
  "\x57\xc9\x25\x4d\xcc\x62\xb7\x2d\xdc\x01\x0b\xb4\x04\x3e\xa1\x1c";
static const uint8_t rawRecvPrivKey[ECE_WEBPUSH_PRIVATE_KEY_LENGTH] =
  "\xab\x57\x57\xa7\x0d\xd4\xa5\x3e\x55\x3a\x6b\xbf\x71\xff\xef\xea"
  "\x28\x74\xec\x07\xa6\xb3\x79\xe3\xc4\x8f\x89\x5a\x02\xdc\x33\xde";
static const uint8_t rawRecvPubKey[ECE_WEBPUSH_PUBLIC_KEY_LENGTH] =
  "\x04\x25\x71\xb2\xbe\xcd\xfd\xe3\x60\x55\x1a\xaf\x1e\xd0\xf4\xcd"
  "\x36\x6c\x11\xce\xbe\x55\x5f\x89\xbc\xb7\xb1\x86\xa5\x33\x39\x17"
  "\x31\x68\xec\xe2\xeb\xe0\x18\x59\x7b\xd3\x04\x79\xb8\x6e\x3c\x8f"
  "\x8e\xce\xd5\x77\xca\x59\x18\x7e\x92\x46\x99\x0d\xb6\x82\x00\x8b"
  "\x0e";
static const uint8_t authSecret[ECE_WEBPUSH_AUTH_SECRET_LENGTH] =
  "\x05\x30\x59\x32\xa1\xc7\xea\xbe\x13\xb6\xce\xc9\xfd\xa4\x88\x82";
static const uint8_t salt[ECE_SALT_LENGTH] =
  "\x0c\x6b\xfa\xad\xad\x67\x95\x88\x03\x09\x2d\x45\x46\x76\xf3\x97";

static void
ece_fuzz_webpush_aes128gcm_roundtrip(uint32_t recordDataLen, size_t padLen,
                                     const uint8_t* input, size_t inputLen) {
  uint32_t rs = recordDataLen + ECE_AES128GCM_PAD_SIZE + ECE_TAG_LENGTH;
  size_t encryptedCapacity =
    ece_aes128gcm_payload_max_length(rs, padLen, inputLen);
  if (!encryptedCapacity) {
    fputs("Got 0 for aes128gcm payload max length; want > 0\n", stderr);
    abort();
  }

  uint8_t* encrypted = malloc(encryptedCapacity);
  if (!encrypted) {
    return;
  }
  size_t encryptedLen = encryptedCapacity;
  int err = ece_webpush_aes128gcm_encrypt_with_keys(
    rawSenderPrivKey, sizeof(rawSenderPrivKey), authSecret, sizeof(authSecret),
    salt, sizeof(salt), rawRecvPubKey, sizeof(rawRecvPubKey), rs, padLen, input,
    inputLen, encrypted, &encryptedLen);
  if (err || !encryptedLen || encryptedLen > encryptedCapacity) {
    fprintf(stderr,
            "Got aes128gcm encryption status %d, payload length %zu; "
            "want status 0, length 1 to %zu\n",
            err, encryptedLen, encryptedCapacity);
    abort();
  }

  size_t outputLen =
    ece_aes128gcm_plaintext_max_length(encrypted, encryptedLen);
  if (outputLen < inputLen || outputLen > encryptedLen) {
    fprintf(stderr,
            "Got %zu for aes128gcm plaintext max length; want %zu to %zu\n",
            outputLen, inputLen, encryptedLen);
    abort();
  }
  uint8_t* output = malloc(outputLen);
  if (output) {
    err = ece_webpush_aes128gcm_decrypt(
      rawRecvPrivKey, sizeof(rawRecvPrivKey), authSecret, sizeof(authSecret),
      encrypted, encryptedLen, output, &outputLen);
    if (err || outputLen != inputLen || memcmp(output, input, inputLen)) {
      fprintf(stderr, "Wrong output for aes128gcm round trip (error %d)\n",
              err);
      abort();
    }
    free(output);
  }
  free(encrypted);
}

static void
ece_fuzz_webpush_aesgcm_roundtrip(uint32_t recordDataLen, size_t padLen,
                                  const uint8_t* input, size_t inputLen) {
  uint32_t rs = recordDataLen + ECE_AESGCM_PAD_SIZE;
  size_t encryptedCapacity =
    ece_aesgcm_ciphertext_max_length(rs, padLen, inputLen);
  if (!encryptedCapacity) {
    fputs("Got 0 for aesgcm ciphertext max length; want > 0\n", stderr);
    abort();
  }

  uint8_t* encrypted = malloc(encryptedCapacity);
  if (!encrypted) {
    return;
  }
  size_t encryptedLen = encryptedCapacity;
  uint8_t rawSenderPubKey[ECE_WEBPUSH_PUBLIC_KEY_LENGTH];
  int err = ece_webpush_aesgcm_encrypt_with_keys(
    rawSenderPrivKey, sizeof(rawSenderPrivKey), authSecret, sizeof(authSecret),
    salt, sizeof(salt), rawRecvPubKey, sizeof(rawRecvPubKey), rs, padLen, input,
    inputLen, rawSenderPubKey, sizeof(rawSenderPubKey), encrypted,
    &encryptedLen);
  if (err || !encryptedLen || encryptedLen > encryptedCapacity) {
    fprintf(stderr,
            "Got aesgcm encryption status %d, ciphertext length %zu; "
            "want status 0, length 1 to %zu\n",
            err, encryptedLen, encryptedCapacity);
    abort();
  }

  size_t outputLen = ece_aesgcm_plaintext_max_length(rs, encryptedLen);
  if (outputLen < inputLen || outputLen > encryptedLen) {
    fprintf(stderr,
            "Got %zu for aesgcm plaintext max length; want %zu to %zu\n",
            outputLen, inputLen, encryptedLen);
    abort();
  }
  uint8_t* output = malloc(outputLen);
  if (output) {
    err = ece_webpush_aesgcm_decrypt(
      rawRecvPrivKey, sizeof(rawRecvPrivKey), authSecret, sizeof(authSecret),
      salt, sizeof(salt), rawSenderPubKey, sizeof(rawSenderPubKey), rs,
      encrypted, encryptedLen, output, &outputLen);
    if (err || outputLen != inputLen || memcmp(output, input, inputLen)) {
      fprintf(stderr, "Wrong output for aesgcm round trip (error %d)\n", err);
      abort();
    }
    free(output);
  }
  free(encrypted);
}

int
ece_fuzz_roundtrip(const uint8_t* data, size_t size) {
  // 2 control bytes, then 1 to 4096 bytes of plaintext.
  if (size < 3 || size > 2 + 4096) {
    return 0;
  }
  uint32_t recordDataLen = 1u + data[0];
  size_t padLen = data[1];
  const uint8_t* input = data + 2;
  size_t inputLen = size - 2;

  // For multi-byte records, reserve at least 1 plaintext byte per record
  // with padding. 1-byte records can contain either 1 byte of plaintext and
  // no padding, or 1 byte of padding and no plaintext.
  size_t maxPadLen = (recordDataLen - 1) * inputLen;
  if (recordDataLen > 1 && padLen > maxPadLen) {
    padLen = maxPadLen;
  }
  ece_fuzz_webpush_aes128gcm_roundtrip(recordDataLen, padLen, input, inputLen);
  ece_fuzz_webpush_aesgcm_roundtrip(recordDataLen, padLen, input, inputLen);
  return 0;
}
