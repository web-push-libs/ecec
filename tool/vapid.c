#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/sha.h>

#include <ece.h>
#include <ece/keys.h>

#define VAPID_HEADER "{\"alg\":\"ES256\",\"typ\":\"JWT\"}"
#define VAPID_HEADER_LENGTH 27
#define VAPID_ES256_COMPONENT_LENGTH 32

static const char vapid_hex_table[] = "0123456789abcdef";

// Indicates whether `c` is an ASCII control character, and must be escaped
// to appear in a JSON string.
static inline bool
vapid_json_escape_is_control(char c) {
  return c >= '\0' && c <= '\x1f';
}

// Returns an escaped literal for a control character, double quote, or reverse
// solidus; `\0` otherwise.
static inline char
vapid_json_escape_literal(char c) {
  switch (c) {
  case '\b':
    return 'b';
  case '\n':
    return 'n';
  case '\f':
    return 'f';
  case '\r':
    return 'r';
  case '\t':
    return 't';
  case '"':
  case '\\':
    return c;
  }
  return '\0';
}

// Writes a Unicode escape sequence for a control character.
static inline size_t
vapid_json_escape_unicode(char c, char* result) {
  result[0] = '\\';
  result[1] = 'u';
  result[2] = '0';
  result[3] = '0';
  result[4] = vapid_hex_table[(c >> 4) & 0xf];
  result[5] = vapid_hex_table[c & 0xf];
  return 6;
}

// Returns the length of `str` as a JSON string, including room for double
// quotes and escape sequences for special characters.
static size_t
vapid_json_quoted_length(const char* str, size_t strLen) {
  // 2 bytes for the opening and closing quotes.
  size_t len = 2;
  for (size_t i = 0; i < strLen; i++) {
    if (vapid_json_escape_literal(str[i])) {
      // 2 bytes: "\", followed by the escaped literal.
      len += 2;
    } else if (vapid_json_escape_is_control(str[i])) {
      // 6 bytes: "\u", followed by a four-byte Unicode escape sequence.
      len += 6;
    } else {
      len++;
    }
  }
  return len;
}

// Converts `str` into a double-quoted JSON string and escapes all special
// characters. This is the only JSON encoding we'll need to do, since our claims
// object contains two strings and a number.
static char*
vapid_json_quote(const char* str, size_t strLen) {
  size_t quotedLen = vapid_json_quoted_length(str, strLen);
  char* quotedStr = malloc(quotedLen + 1);
  if (!quotedStr) {
    return NULL;
  }
  char* result = quotedStr;
  *result++ = '"';
  for (size_t i = 0; i < strLen; i++) {
    char escLiteral = vapid_json_escape_literal(str[i]);
    if (escLiteral) {
      // Some special characters have escaped literal forms.
      *result++ = '\\';
      *result++ = escLiteral;
    } else if (vapid_json_escape_is_control(str[i])) {
      // Other control characters need Unicode escape sequences.
      result += vapid_json_escape_unicode(str[i], result);
    } else {
      *result++ = str[i];
    }
  }
  *result++ = '"';
  quotedStr[quotedLen] = '\0';
  return quotedStr;
}

// Builds and returns the signature base string. This is what we'll sign with
// our private key. The base string is *not* null-terminated.
static char*
vapid_build_signature_base(const char* aud, size_t audLen, uint32_t exp,
                           const char* sub, size_t subLen, size_t* sigBaseLen) {
  char* quotedAud = NULL;
  char* quotedSub = NULL;
  char* payload = NULL;
  char* sigBase = NULL;

  // Build the payload, which contains the audience, expiry, and subject claims.
  // Since we only need to include three claims, and since this tool is meant to
  // show how Vapid works with few dependencies, we build our JSON string using
  // `sprintf`. I don't recommend this approach; it's almost always better to
  // use a proper serialization library.
  quotedAud = vapid_json_quote(aud, audLen);
  if (!quotedAud) {
    goto end;
  }
  quotedSub = vapid_json_quote(sub, subLen);
  if (!quotedSub) {
    goto end;
  }
  int payloadLen =
    snprintf(NULL, 0, "{\"aud\":%s,\"exp\":%" PRIu32 ",\"sub\":%s}", quotedAud,
             exp, quotedSub);
  if (payloadLen <= 0) {
    goto end;
  }
  // Allocate an extra byte for the null terminator, which `sprintf` appends.
  payload = malloc((size_t) payloadLen + 1);
  if (!payload) {
    goto end;
  }
  if (sprintf(payload, "{\"aud\":%s,\"exp\":%" PRIu32 ",\"sub\":%s}", quotedAud,
              exp, quotedSub) <= 0) {
    goto end;
  }

  // Determine the Base64url-encoded sizes of the header and payload, and
  // allocate a buffer large enough to hold the encoded strings and a `.`
  // separator.
  size_t b64HeaderLen = ece_base64url_encode(
    VAPID_HEADER, VAPID_HEADER_LENGTH, ECE_BASE64URL_OMIT_PADDING, NULL, 0);
  size_t b64PayloadLen = ece_base64url_encode(
    payload, (size_t) payloadLen, ECE_BASE64URL_OMIT_PADDING, NULL, 0);
  *sigBaseLen = b64HeaderLen + b64PayloadLen + 1;
  sigBase = malloc(*sigBaseLen);
  if (!sigBase) {
    goto end;
  }

  // Finally, write the encoded header, a `.`, and the encoded payload.
  ece_base64url_encode(VAPID_HEADER, VAPID_HEADER_LENGTH,
                       ECE_BASE64URL_OMIT_PADDING, sigBase, b64HeaderLen);
  sigBase[b64HeaderLen] = '.';
  ece_base64url_encode(payload, (size_t) payloadLen, ECE_BASE64URL_OMIT_PADDING,
                       &sigBase[b64HeaderLen + 1], b64PayloadLen);

end:
  free(quotedAud);
  free(quotedSub);
  free(payload);
  return sigBase;
}

// Signs a signature base string with the given `key`, and returns the raw
// signature.
static uint8_t*
vapid_sign(EVP_PKEY* key, const void* sigBase, size_t sigBaseLen,
           size_t* sigLen) {
  ECDSA_SIG* sig = NULL;
  const BIGNUM* r;
  const BIGNUM* s;
  uint8_t* rawSig = NULL;

  // Our algorithm is "ES256", so we compute the SHA-256 digest.
  uint8_t digest[SHA256_DIGEST_LENGTH];
  if (!SHA256(sigBase, sigBaseLen, digest)) {
    return NULL;
  }

  // OpenSSL's `EVP_DigestSign*` API returns a DER-encoded signature. We use
  // the (deprecated) `ECDSA_do_sign` here instead, so we can write `r` and `s`
  // directly in the JWS format.
  EC_KEY* ecKey = EVP_PKEY_get1_EC_KEY(key);
  if (!ecKey) {
    return NULL;
  }
  sig = ECDSA_do_sign(digest, sizeof(digest), ecKey);
  EC_KEY_free(ecKey);
  if (!sig) {
    goto end;
  }
  ECDSA_SIG_get0(sig, &r, &s);

  rawSig = malloc(2 * VAPID_ES256_COMPONENT_LENGTH);
  if (!rawSig) {
    goto end;
  }

  // JWS encodes ES256 as two 32-byte, big-endian integers,
  // left-padded with zeros.
  if (BN_bn2binpad(r, rawSig, VAPID_ES256_COMPONENT_LENGTH) < 0 ||
      BN_bn2binpad(s, &rawSig[VAPID_ES256_COMPONENT_LENGTH],
                   VAPID_ES256_COMPONENT_LENGTH) < 0) {
    free(rawSig);
    rawSig = NULL;
    goto end;
  }
  *sigLen = 2 * VAPID_ES256_COMPONENT_LENGTH;

end:
  ECDSA_SIG_free(sig);
  return rawSig;
}

// Builds a signed Vapid token to include in the `Authorization` header. The
// token is null-terminated.
static char*
vapid_build_token(EVP_PKEY* key, const char* aud, size_t audLen, uint32_t exp,
                  const char* sub, size_t subLen) {
  char* sigBase = NULL;
  uint8_t* sig = NULL;
  char* token = NULL;

  // Build and sign the signature base string.
  size_t sigBaseLen;
  sigBase =
    vapid_build_signature_base(aud, audLen, exp, sub, subLen, &sigBaseLen);
  if (!sigBase) {
    goto error;
  }
  size_t sigLen;
  sig = vapid_sign(key, sigBase, sigBaseLen, &sigLen);
  if (!sig) {
    goto error;
  }

  // The token comprises the base string, another `.`, and the encoded
  // signature. First, we grow the base string to hold the `.`, signature, and
  // null terminator.
  size_t b64SigLen =
    ece_base64url_encode(sig, sigLen, ECE_BASE64URL_OMIT_PADDING, NULL, 0);
  size_t tokenLen = sigBaseLen + 1 + b64SigLen;
  token = realloc(sigBase, tokenLen + 1);
  if (!token) {
    goto error;
  }
  sigBase = NULL;

  // Then, we append the signature, and null-terminate the string.
  token[sigBaseLen] = '.';
  ece_base64url_encode(sig, sigLen, ECE_BASE64URL_OMIT_PADDING,
                       &token[sigBaseLen + 1], b64SigLen);
  token[tokenLen] = '\0';
  goto end;

error:
  free(token);
  token = NULL;

end:
  free(sigBase);
  free(sig);
  return token;
}

static EVP_PKEY*
vapid_import_private_key(const char* b64PrivKey) {
  uint8_t rawPrivKey[ECE_WEBPUSH_PRIVATE_KEY_LENGTH];
  if (ece_base64url_decode(b64PrivKey, strlen(b64PrivKey),
                           ECE_BASE64URL_REJECT_PADDING, rawPrivKey,
                           sizeof(rawPrivKey)) != sizeof(rawPrivKey)) {
    return NULL;
  }

  EVP_PKEY* key = ece_import_private_key(rawPrivKey, sizeof(rawPrivKey));
  if (!key) {
    return NULL;
  }
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
  if (!ctx || EVP_PKEY_pairwise_check(ctx) != 1) {
    EVP_PKEY_free(key);
    key = NULL;
  }
  EVP_PKEY_CTX_free(ctx);
  return key;
}

static char*
vapid_export_private_key(const EVP_PKEY* key) {
  uint8_t rawPrivKey[ECE_WEBPUSH_PRIVATE_KEY_LENGTH];
  if (!ece_export_private_key(key, rawPrivKey, sizeof(rawPrivKey))) {
    return NULL;
  }
  size_t b64PrivKeyLen = ece_base64url_encode(
    rawPrivKey, sizeof(rawPrivKey), ECE_BASE64URL_OMIT_PADDING, NULL, 0);
  if (!b64PrivKeyLen) {
    return NULL;
  }
  char* b64PrivKey = malloc(b64PrivKeyLen + 1);
  if (!b64PrivKey) {
    return NULL;
  }
  ece_base64url_encode(rawPrivKey, sizeof(rawPrivKey),
                       ECE_BASE64URL_OMIT_PADDING, b64PrivKey, b64PrivKeyLen);
  b64PrivKey[b64PrivKeyLen] = '\0';
  return b64PrivKey;
}

static char*
vapid_export_public_key(const EVP_PKEY* key) {
  uint8_t rawPubKey[ECE_WEBPUSH_PUBLIC_KEY_LENGTH];
  if (!ece_export_public_key(key, rawPubKey, sizeof(rawPubKey))) {
    return NULL;
  }
  size_t b64PubKeyLen = ece_base64url_encode(
    rawPubKey, sizeof(rawPubKey), ECE_BASE64URL_OMIT_PADDING, NULL, 0);
  char* b64PubKey = malloc(b64PubKeyLen + 1);
  if (!b64PubKey) {
    return NULL;
  }
  ece_base64url_encode(rawPubKey, sizeof(rawPubKey), ECE_BASE64URL_OMIT_PADDING,
                       b64PubKey, b64PubKeyLen);
  b64PubKey[b64PubKeyLen] = '\0';
  return b64PubKey;
}

static bool
vapid_parse_expiry(const char* str, uint32_t* exp) {
  uint64_t value = 0;
  for (; *str; str++) {
    if (*str < '0' || *str > '9') {
      return false;
    }
    value = value * 10 + (uint32_t) (*str - '0');
    if (value > UINT32_MAX) {
      return false;
    }
  }
  if (!value) {
    return false;
  }
  *exp = (uint32_t) value;
  return true;
}

static void
usage(void) {
  fprintf(stderr, "usage: vapid -a audience -e expiry -s subject [-k key]\n");
}

int
main(int argc, char** argv) {
  bool ok = true;

  const char* aud = NULL;
  uint32_t exp = 0;
  const char* sub = NULL;
  EVP_PKEY* key = NULL;

  char* b64PrivKey = NULL;
  char* b64PubKey = NULL;
  char* token = NULL;

  for (int i = 1; i < argc && ok; i++) {
    const char* arg = argv[i];
    if (arg[0] != '-' || !arg[1] || !strchr("aesk", arg[1])) {
      usage();
      ok = false;
      break;
    }

    // Accept both `-kKEY` and `-k KEY`.
    const char* value = arg + 2;
    if (!*value) {
      ++i;
      if (i >= argc) {
        usage();
        ok = false;
        break;
      }
      value = argv[i];
    }

    switch (arg[1]) {
    case 'a':
      aud = value;
      break;

    case 'e':
      ok = vapid_parse_expiry(value, &exp);
      if (!ok) {
        fprintf(stderr, "vapid: Invalid expiry\n");
      }
      break;

    case 's':
      sub = value;
      break;

    case 'k':
      EVP_PKEY_free(key);
      key = vapid_import_private_key(value);
      if (!key) {
        fprintf(stderr, "vapid: Invalid EC private key\n");
        ok = false;
      }
      break;
    }
  }
  if (!ok) {
    goto end;
  }
  if (!aud || !exp || !sub) {
    usage();
    ok = false;
    goto end;
  }
  if (!key) {
    key = ece_generate_key();
    if (!key) {
      fprintf(stderr, "vapid: Error generating EC keys\n");
      ok = false;
      goto end;
    }

    b64PrivKey = vapid_export_private_key(key);
    if (!b64PrivKey) {
      fprintf(stderr, "vapid: Error exporting private key\n");
      ok = false;
      goto end;
    }
  }
  b64PubKey = vapid_export_public_key(key);
  if (!b64PubKey) {
    fprintf(stderr, "vapid: Error exporting public key\n");
    ok = false;
    goto end;
  }
  token = vapid_build_token(key, aud, strlen(aud), exp, sub, strlen(sub));
  if (!token) {
    fprintf(stderr, "vapid: Error signing token\n");
    ok = false;
    goto end;
  }

  if (b64PrivKey) {
    printf("Private key: %s\n", b64PrivKey);
  }
  printf("Public key: %s\n", b64PubKey);
  printf("Expiry: %" PRIu32 "\n", exp);
  printf("Token: %s\n", token);

end:
  EVP_PKEY_free(key);
  free(b64PrivKey);
  free(b64PubKey);
  free(token);
  return !ok;
}
