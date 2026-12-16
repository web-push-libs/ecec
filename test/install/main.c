#include <ece.h>
#include <stdio.h>

int
main(void) {
  uint8_t privateKey[ECE_WEBPUSH_PRIVATE_KEY_LENGTH];
  uint8_t publicKey[ECE_WEBPUSH_PUBLIC_KEY_LENGTH];
  uint8_t authSecret[ECE_WEBPUSH_AUTH_SECRET_LENGTH];
  int err = ece_webpush_generate_keys(privateKey, sizeof(privateKey), publicKey,
                                      sizeof(publicKey), authSecret,
                                      sizeof(authSecret));
  if (err != ECE_OK) {
    fprintf(stderr, "Error generating keys: %d\n", err);
    return 1;
  }
  return 0;
}
