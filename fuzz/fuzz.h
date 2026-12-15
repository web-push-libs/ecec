#ifndef ECE_FUZZ_H
#define ECE_FUZZ_H

#include <stddef.h>
#include <stdint.h>

int
ece_fuzz_headers(const uint8_t* data, size_t size);

int
ece_fuzz_base64url(const uint8_t* data, size_t size);

int
ece_fuzz_payload(const uint8_t* data, size_t size);

int
ece_fuzz_roundtrip(const uint8_t* data, size_t size);

#endif
