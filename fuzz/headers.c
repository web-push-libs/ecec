#include "ece.h"
#include "fuzz.h"

#include <stdlib.h>
#include <string.h>

int
ece_fuzz_headers(const uint8_t* data, size_t size) {
  if (!size) {
    return 0;
  }

  // `Crypto-Key` header on the first line; `Encryption` on the second.
  const uint8_t* separator = memchr(data, '\n', size);
  if (!separator) {
    return 0;
  }
  size_t cryptoKeyLen = (size_t) (separator - data);
  size_t encryptionLen = size - cryptoKeyLen - 1;

  char* cryptoKey = malloc(cryptoKeyLen + 1);
  char* encryption = malloc(encryptionLen + 1);
  if (cryptoKey && encryption) {
    memcpy(cryptoKey, data, cryptoKeyLen);
    cryptoKey[cryptoKeyLen] = '\0';
    memcpy(encryption, separator + 1, encryptionLen);
    encryption[encryptionLen] = '\0';

    uint8_t salt[ECE_SALT_LENGTH];
    uint8_t publicKey[ECE_WEBPUSH_PUBLIC_KEY_LENGTH];
    uint32_t rs;
    ece_webpush_aesgcm_headers_extract_params(cryptoKey, encryption, salt,
                                              sizeof(salt), publicKey,
                                              sizeof(publicKey), &rs);
  }
  free(encryption);
  free(cryptoKey);
  return 0;
}
