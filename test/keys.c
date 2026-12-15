#include "test.h"

void
test_webpush_generate_keys_err(void) {
  uint8_t privKey[ECE_WEBPUSH_PRIVATE_KEY_LENGTH];
  uint8_t pubKey[ECE_WEBPUSH_PUBLIC_KEY_LENGTH];
  uint8_t authSecret[ECE_WEBPUSH_AUTH_SECRET_LENGTH];
  int err =
    ece_webpush_generate_keys(privKey, sizeof(privKey) - 1, pubKey,
                              sizeof(pubKey), authSecret, sizeof(authSecret));
  ece_assert(err == ECE_ERROR_INVALID_PRIVATE_KEY,
             "Got %d for a short private key buffer", err);

  err = ece_webpush_generate_keys(privKey, sizeof(privKey), pubKey,
                                  sizeof(pubKey) - 1, authSecret,
                                  sizeof(authSecret));
  ece_assert(err == ECE_ERROR_INVALID_PUBLIC_KEY,
             "Got %d for a short public key buffer", err);
}
