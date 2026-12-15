#include "ece.h"
#include "fuzz.h"

#include <stdio.h>
#include <stdlib.h>

int
ece_fuzz_payload(const uint8_t* data, size_t size) {
  const uint8_t* salt = NULL;
  size_t saltLen = 0;
  const uint8_t* keyId = NULL;
  size_t keyIdLen = 0;
  uint32_t rs = 0;
  const uint8_t* ciphertext = NULL;
  size_t ciphertextLen = 0;
  int err = ece_aes128gcm_payload_extract_params(data, size, &salt, &saltLen,
                                                 &keyId, &keyIdLen, &rs,
                                                 &ciphertext, &ciphertextLen);
  size_t maxPlaintextLen = ece_aes128gcm_plaintext_max_length(data, size);
  if (err) {
    if (maxPlaintextLen) {
      fprintf(stderr,
              "Got plaintext max length %zu for rejected payload; want 0\n",
              maxPlaintextLen);
      abort();
    }
    return 0;
  }

  size_t headerLen = ECE_AES128GCM_HEADER_LENGTH;
  if (size <= headerLen || keyIdLen != data[headerLen - 1] ||
      keyIdLen >= size - headerLen || salt != data ||
      saltLen != ECE_SALT_LENGTH ||
      keyId != (keyIdLen ? data + headerLen : NULL) ||
      ciphertext != data + headerLen + keyIdLen ||
      ciphertextLen != size - headerLen - keyIdLen ||
      rs < ECE_AES128GCM_MIN_RS || maxPlaintextLen > ciphertextLen) {
    fputs("Wrong parameters or plaintext max length for accepted payload\n",
          stderr);
    abort();
  }

  return 0;
}
