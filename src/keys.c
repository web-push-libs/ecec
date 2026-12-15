#include "ece/keys.h"
#include "ece.h"

#include <assert.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/obj_mac.h>
#include <openssl/param_build.h>
#include <openssl/params.h>

#define ECE_WEBPUSH_CURVE "P-256"
#define ECE_WEBPUSH_SHARED_SECRET_LENGTH 32

// Writes an unsigned 16-bit integer in network byte order.
static inline void
ece_write_uint16_be(uint8_t* bytes, uint16_t value) {
  bytes[0] = (value >> 8) & 0xff;
  bytes[1] = value & 0xff;
}

// Extracts an unsigned 64-bit integer in network byte order.
static inline uint64_t
ece_read_uint64_be(const uint8_t* bytes) {
  uint64_t value = bytes[7];
  value |= (uint64_t) bytes[6] << 8;
  value |= (uint64_t) bytes[5] << 16;
  value |= (uint64_t) bytes[4] << 24;
  value |= (uint64_t) bytes[3] << 32;
  value |= (uint64_t) bytes[2] << 40;
  value |= (uint64_t) bytes[1] << 48;
  value |= (uint64_t) bytes[0] << 56;
  return value;
}

// Writes an unsigned 64-bit integer in network byte order.
static inline void
ece_write_uint64_be(uint8_t* bytes, uint64_t value) {
  bytes[0] = (value >> 56) & 0xff;
  bytes[1] = (value >> 48) & 0xff;
  bytes[2] = (value >> 40) & 0xff;
  bytes[3] = (value >> 32) & 0xff;
  bytes[4] = (value >> 24) & 0xff;
  bytes[5] = (value >> 16) & 0xff;
  bytes[6] = (value >> 8) & 0xff;
  bytes[7] = value & 0xff;
}

void
ece_generate_iv(const uint8_t* nonce, uint64_t counter, uint8_t* iv) {
  // Copy the first 4 bytes as-is, since `(x ^ 0) == x`.
  size_t offset = ECE_NONCE_LENGTH - 8;
  memcpy(iv, nonce, offset);
  // Combine the remaining unsigned 64-bit integer with the record sequence
  // number using XOR. See the "nonce derivation" section of the draft.
  uint64_t mask = ece_read_uint64_be(&nonce[offset]);
  ece_write_uint64_be(&iv[offset], mask ^ counter);
}

EVP_PKEY*
ece_generate_key(void) {
  return EVP_EC_gen(ECE_WEBPUSH_CURVE);
}

// Imports an EC public key or key pair. The caller retains
// ownership of `params`.
static EVP_PKEY*
ece_key_from_params(OSSL_PARAM* params, int selection) {
  EVP_PKEY* key = NULL;
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
  if (!ctx || EVP_PKEY_fromdata_init(ctx) != 1 ||
      EVP_PKEY_fromdata(ctx, &key, selection, params) != 1) {
    EVP_PKEY_free(key);
    key = NULL;
  }
  EVP_PKEY_CTX_free(ctx);
  return key;
}

EVP_PKEY*
ece_import_private_key(const uint8_t* rawKey, size_t rawKeyLen) {
  if (rawKeyLen != ECE_WEBPUSH_PRIVATE_KEY_LENGTH) {
    return NULL;
  }

  // `EVP_PKEY_fromdata` doesn't compute the public point from the scalar;
  // Web Push needs the public key for the HKDF info string.
  EVP_PKEY* key = NULL;
  OSSL_PARAM_BLD* builder = NULL;
  OSSL_PARAM* params = NULL;
  EC_POINT* point = NULL;
  EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
  BIGNUM* privKey = BN_secure_new();
  if (!group || !privKey ||
      !BN_bin2bn(rawKey, ECE_WEBPUSH_PRIVATE_KEY_LENGTH, privKey) ||
      BN_is_zero(privKey) || BN_cmp(privKey, EC_GROUP_get0_order(group)) >= 0) {
    goto end;
  }
  uint8_t pubKey[ECE_WEBPUSH_PUBLIC_KEY_LENGTH];
  point = EC_POINT_new(group);
  if (!point || EC_POINT_mul(group, point, privKey, NULL, NULL, NULL) != 1 ||
      EC_POINT_point2oct(group, point, POINT_CONVERSION_UNCOMPRESSED, pubKey,
                         sizeof(pubKey), NULL) != sizeof(pubKey)) {
    goto end;
  }

  builder = OSSL_PARAM_BLD_new();
  if (!builder ||
      !OSSL_PARAM_BLD_push_utf8_string(builder, OSSL_PKEY_PARAM_GROUP_NAME,
                                       ECE_WEBPUSH_CURVE, 0) ||
      !OSSL_PARAM_BLD_push_octet_string(builder, OSSL_PKEY_PARAM_PUB_KEY,
                                        pubKey, sizeof(pubKey)) ||
      !OSSL_PARAM_BLD_push_BN_pad(builder, OSSL_PKEY_PARAM_PRIV_KEY, privKey,
                                  ECE_WEBPUSH_PRIVATE_KEY_LENGTH)) {
    goto end;
  }
  params = OSSL_PARAM_BLD_to_param(builder);
  if (!params) {
    goto end;
  }
  key = ece_key_from_params(params, EVP_PKEY_KEYPAIR);

end:
  OSSL_PARAM_free(params);
  OSSL_PARAM_BLD_free(builder);
  BN_clear_free(privKey);
  EC_POINT_free(point);
  EC_GROUP_free(group);
  return key;
}

EVP_PKEY*
ece_import_public_key(const uint8_t* rawKey, size_t rawKeyLen) {
  if (!rawKeyLen || rawKeyLen > ECE_WEBPUSH_PUBLIC_KEY_LENGTH) {
    return NULL;
  }
  OSSL_PARAM params[] = {
    OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
                                     ECE_WEBPUSH_CURVE, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void*) rawKey, rawKeyLen),
    OSSL_PARAM_END,
  };
  return ece_key_from_params(params, EVP_PKEY_PUBLIC_KEY);
}

bool
ece_export_private_key(const EVP_PKEY* key, uint8_t* rawKey, size_t rawKeyLen) {
  BIGNUM* privKey = NULL;
  bool ok =
    rawKeyLen >= ECE_WEBPUSH_PRIVATE_KEY_LENGTH &&
    EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_PRIV_KEY, &privKey) == 1 &&
    BN_bn2binpad(privKey, rawKey, ECE_WEBPUSH_PRIVATE_KEY_LENGTH) ==
      ECE_WEBPUSH_PRIVATE_KEY_LENGTH;
  BN_clear_free(privKey);
  return ok;
}

bool
ece_export_public_key(const EVP_PKEY* key, uint8_t* rawKey, size_t rawKeyLen) {
  size_t pubKeyLen;
  return rawKeyLen >= ECE_WEBPUSH_PUBLIC_KEY_LENGTH &&
         EVP_PKEY_get_octet_string_param(key,
                                         OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
                                         rawKey, rawKeyLen, &pubKeyLen) == 1 &&
         pubKeyLen == ECE_WEBPUSH_PUBLIC_KEY_LENGTH;
}

// HKDF from RFC 5869: `HKDF-Expand(HKDF-Extract(salt, ikm), info, length)`.
static int
ece_hkdf_sha256(const void* salt, size_t saltLen, const void* ikm,
                size_t ikmLen, const void* info, size_t infoLen,
                uint8_t* output, size_t outputLen) {
  EVP_KDF* hkdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
  if (!hkdf) {
    return ECE_ERROR_HKDF;
  }
  EVP_KDF_CTX* ctx = EVP_KDF_CTX_new(hkdf);
  EVP_KDF_free(hkdf);
  if (!ctx) {
    return ECE_ERROR_HKDF;
  }
  const OSSL_PARAM params[] = {
    OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA256", 0),
    OSSL_PARAM_octet_string(OSSL_KDF_PARAM_SALT, (void*) salt, saltLen),
    OSSL_PARAM_octet_string(OSSL_KDF_PARAM_KEY, (void*) ikm, ikmLen),
    OSSL_PARAM_octet_string(OSSL_KDF_PARAM_INFO, (void*) info, infoLen),
    OSSL_PARAM_END,
  };
  int result = EVP_KDF_derive(ctx, output, outputLen, params);
  EVP_KDF_CTX_free(ctx);
  return result == 1 ? ECE_OK : ECE_ERROR_HKDF;
}

// P-256 ECDH produces a fixed-width, 32-byte shared secret.
static bool
ece_compute_secret(EVP_PKEY* privKey, EVP_PKEY* pubKey, uint8_t* sharedSecret) {
  size_t sharedSecretLen = ECE_WEBPUSH_SHARED_SECRET_LENGTH;
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(NULL, privKey, NULL);
  bool ok = ctx && EVP_PKEY_derive_init(ctx) == 1 &&
            EVP_PKEY_derive_set_peer(ctx, pubKey) == 1 &&
            EVP_PKEY_derive(ctx, sharedSecret, &sharedSecretLen) == 1 &&
            sharedSecretLen == ECE_WEBPUSH_SHARED_SECRET_LENGTH;
  EVP_PKEY_CTX_free(ctx);
  return ok;
}

// The "aes128gcm" IKM info string is "WebPush: info\0", followed by the
// receiver and sender public keys.
static int
ece_webpush_aes128gcm_generate_info(EVP_PKEY* recvKey, EVP_PKEY* senderKey,
                                    const char* prefix, size_t prefixLen,
                                    uint8_t* info) {
  size_t offset = 0;

  // Copy the prefix.
  memcpy(info, prefix, prefixLen);
  offset += prefixLen;

  // Copy the receiver public key.
  if (!ece_export_public_key(recvKey, &info[offset],
                             ECE_WEBPUSH_PUBLIC_KEY_LENGTH)) {
    return ECE_ERROR_ENCODE_PUBLIC_KEY;
  }
  offset += ECE_WEBPUSH_PUBLIC_KEY_LENGTH;

  // Copy the sender public key.
  if (!ece_export_public_key(senderKey, &info[offset],
                             ECE_WEBPUSH_PUBLIC_KEY_LENGTH)) {
    return ECE_ERROR_ENCODE_PUBLIC_KEY;
  }

  return ECE_OK;
}

int
ece_aes128gcm_derive_key_and_nonce(const uint8_t* salt, size_t saltLen,
                                   const uint8_t* ikm, size_t ikmLen,
                                   uint8_t* key, uint8_t* nonce) {
  int err =
    ece_hkdf_sha256(salt, saltLen, ikm, ikmLen, ECE_AES128GCM_KEY_INFO,
                    ECE_AES128GCM_KEY_INFO_LENGTH, key, ECE_AES_KEY_LENGTH);
  if (err) {
    return err;
  }
  return ece_hkdf_sha256(salt, saltLen, ikm, ikmLen, ECE_AES128GCM_NONCE_INFO,
                         ECE_AES128GCM_NONCE_INFO_LENGTH, nonce,
                         ECE_NONCE_LENGTH);
}

int
ece_webpush_aes128gcm_derive_key_and_nonce(ece_mode_t mode, EVP_PKEY* localKey,
                                           EVP_PKEY* remoteKey,
                                           const uint8_t* authSecret,
                                           size_t authSecretLen,
                                           const uint8_t* salt, size_t saltLen,
                                           uint8_t* key, uint8_t* nonce) {
  int err = ECE_OK;

  uint8_t sharedSecret[ECE_WEBPUSH_SHARED_SECRET_LENGTH];
  if (!ece_compute_secret(localKey, remoteKey, sharedSecret)) {
    err = ECE_ERROR_COMPUTE_SECRET;
    goto end;
  }

  // The new "aes128gcm" scheme includes the sender and receiver public keys in
  // the info string when deriving the Web Push IKM.
  uint8_t ikmInfo[ECE_WEBPUSH_AES128GCM_IKM_INFO_LENGTH];
  switch (mode) {
  case ECE_MODE_ENCRYPT:
    // For encryption, the remote static public key is the receiver key, and the
    // local ephemeral private key is the sender key.
    err = ece_webpush_aes128gcm_generate_info(
      remoteKey, localKey, ECE_WEBPUSH_AES128GCM_IKM_INFO_PREFIX,
      ECE_WEBPUSH_AES128GCM_IKM_INFO_PREFIX_LENGTH, ikmInfo);
    break;

  case ECE_MODE_DECRYPT:
    // For decryption, the local static private key is the receiver key, and the
    // remote ephemeral public key is the sender key.
    err = ece_webpush_aes128gcm_generate_info(
      localKey, remoteKey, ECE_WEBPUSH_AES128GCM_IKM_INFO_PREFIX,
      ECE_WEBPUSH_AES128GCM_IKM_INFO_PREFIX_LENGTH, ikmInfo);
    break;

  default:
    assert(false);
    err = ECE_ERROR_DECRYPT;
  }
  if (err) {
    goto end;
  }
  uint8_t ikm[ECE_WEBPUSH_IKM_LENGTH];
  err = ece_hkdf_sha256(authSecret, authSecretLen, sharedSecret,
                        sizeof(sharedSecret), ikmInfo, sizeof(ikmInfo), ikm,
                        sizeof(ikm));
  if (err) {
    goto end;
  }

  err = ece_aes128gcm_derive_key_and_nonce(salt, saltLen, ikm, sizeof(ikm), key,
                                           nonce);

end:
  OPENSSL_cleanse(sharedSecret, sizeof(sharedSecret));
  return err;
}

// The "aesgcm" info string is "Content-Encoding: <aesgcm | nonce>\0P-256\0",
// followed by the length-prefixed (unsigned 16-bit integers) receiver and
// sender public keys.
static int
ece_webpush_aesgcm_generate_info(EVP_PKEY* recvKey, EVP_PKEY* senderKey,
                                 const char* prefix, size_t prefixLen,
                                 uint8_t* info) {
  size_t offset = 0;

  // Copy the prefix.
  memcpy(info, prefix, prefixLen);
  offset += prefixLen;

  // Copy the length-prefixed receiver public key.
  ece_write_uint16_be(&info[offset], ECE_WEBPUSH_PUBLIC_KEY_LENGTH);
  offset += 2;
  if (!ece_export_public_key(recvKey, &info[offset],
                             ECE_WEBPUSH_PUBLIC_KEY_LENGTH)) {
    return ECE_ERROR_ENCODE_PUBLIC_KEY;
  }
  offset += ECE_WEBPUSH_PUBLIC_KEY_LENGTH;

  // Copy the length-prefixed sender public key.
  ece_write_uint16_be(&info[offset], ECE_WEBPUSH_PUBLIC_KEY_LENGTH);
  offset += 2;
  if (!ece_export_public_key(senderKey, &info[offset],
                             ECE_WEBPUSH_PUBLIC_KEY_LENGTH)) {
    return ECE_ERROR_ENCODE_PUBLIC_KEY;
  }

  return ECE_OK;
}

int
ece_webpush_aesgcm_derive_key_and_nonce(ece_mode_t mode, EVP_PKEY* localKey,
                                        EVP_PKEY* remoteKey,
                                        const uint8_t* authSecret,
                                        size_t authSecretLen,
                                        const uint8_t* salt, size_t saltLen,
                                        uint8_t* key, uint8_t* nonce) {
  int err = ECE_OK;

  uint8_t sharedSecret[ECE_WEBPUSH_SHARED_SECRET_LENGTH];
  if (!ece_compute_secret(localKey, remoteKey, sharedSecret)) {
    err = ECE_ERROR_COMPUTE_SECRET;
    goto end;
  }

  // The old "aesgcm" scheme uses a static info string to derive the Web Push
  // IKM.
  uint8_t ikm[ECE_WEBPUSH_IKM_LENGTH];
  err = ece_hkdf_sha256(authSecret, authSecretLen, sharedSecret,
                        sizeof(sharedSecret), ECE_WEBPUSH_AESGCM_IKM_INFO,
                        ECE_WEBPUSH_AESGCM_IKM_INFO_LENGTH, ikm, sizeof(ikm));
  if (err) {
    goto end;
  }

  // Next, derive the AES decryption key and nonce. We include the sender and
  // receiver public keys in the info strings.
  uint8_t keyInfo[ECE_WEBPUSH_AESGCM_KEY_INFO_LENGTH];
  uint8_t nonceInfo[ECE_WEBPUSH_AESGCM_NONCE_INFO_LENGTH];
  switch (mode) {
  case ECE_MODE_ENCRYPT:
    err = ece_webpush_aesgcm_generate_info(
      remoteKey, localKey, ECE_WEBPUSH_AESGCM_KEY_INFO_PREFIX,
      ECE_WEBPUSH_AESGCM_KEY_INFO_PREFIX_LENGTH, keyInfo);
    if (err) {
      break;
    }
    err = ece_webpush_aesgcm_generate_info(
      remoteKey, localKey, ECE_WEBPUSH_AESGCM_NONCE_INFO_PREFIX,
      ECE_WEBPUSH_AESGCM_NONCE_INFO_PREFIX_LENGTH, nonceInfo);
    break;

  case ECE_MODE_DECRYPT:
    err = ece_webpush_aesgcm_generate_info(
      localKey, remoteKey, ECE_WEBPUSH_AESGCM_KEY_INFO_PREFIX,
      ECE_WEBPUSH_AESGCM_KEY_INFO_PREFIX_LENGTH, keyInfo);
    if (err) {
      break;
    }
    err = ece_webpush_aesgcm_generate_info(
      localKey, remoteKey, ECE_WEBPUSH_AESGCM_NONCE_INFO_PREFIX,
      ECE_WEBPUSH_AESGCM_NONCE_INFO_PREFIX_LENGTH, nonceInfo);
    break;

  default:
    assert(false);
    err = ECE_ERROR_DECRYPT;
  }
  if (err) {
    goto end;
  }
  err = ece_hkdf_sha256(salt, saltLen, ikm, sizeof(ikm), keyInfo,
                        sizeof(keyInfo), key, ECE_AES_KEY_LENGTH);
  if (err) {
    goto end;
  }
  err = ece_hkdf_sha256(salt, saltLen, ikm, sizeof(ikm), nonceInfo,
                        sizeof(nonceInfo), nonce, ECE_NONCE_LENGTH);

end:
  OPENSSL_cleanse(sharedSecret, sizeof(sharedSecret));
  return err;
}
