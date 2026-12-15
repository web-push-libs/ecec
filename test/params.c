#include "test.h"

#include <inttypes.h>
#include <string.h>

typedef struct webpush_aesgcm_from_params_test_s {
  const char* desc;
  const char* cryptoKey;
  const char* encryption;
  const char* salt;
  const char* rawSenderPubKey;
  size_t saltLen;
  size_t rawSenderPubKeyLen;
  uint32_t rs;
} webpush_aesgcm_from_params_test_t;

static webpush_aesgcm_from_params_test_t webpush_aesgcm_from_params_tests[] = {
  {
    .desc = "8-byte key and salt",
    .cryptoKey = "dh=Iy1Je2Kv11A",
    .encryption = "rs=7;salt=upk1yFkp1xI",
    .salt = "\xba\x99\x35\xc8\x59\x29\xd7\x12",
    .saltLen = 8,
    .rawSenderPubKey = "\x23\x2d\x49\x7b\x62\xaf\xd7\x50",
    .rawSenderPubKeyLen = 8,
    .rs = 7,
  },
  {
    .desc = "16-byte key and salt",
    .cryptoKey = "dh=mwyOULZ4upjVbCpQLRLOeg",
    .encryption = "rs=4096;salt=qzqku7FRdW9Vs97w8O8DoA",
    .salt = "\xab\x3a\xa4\xbb\xb1\x51\x75\x6f\x55\xb3\xde\xf0\xf0\xef\x03\xa0",
    .saltLen = 16,
    .rawSenderPubKey =
      "\x9b\x0c\x8e\x50\xb6\x78\xba\x98\xd5\x6c\x2a\x50\x2d\x12\xce\x7a",
    .rawSenderPubKeyLen = 16,
    .rs = 4096,
  },
  {
    .desc = "Example from draft-ietf-webpush-encryption-04",
    .cryptoKey =
      "dh=BNoRDbb84JGm8g5Z5CFxurSqsXWJ11ItfXEWYVLE85Y7CYkDjXsIEc4aqxYaQ1G8B"
      "qkXCJ6DPpDrWtdWj_mugHU",
    .encryption = "rs=4096;salt=lngarbyKfMoi9Z75xYXmkg",
    .salt = "\x96\x78\x1a\xad\xbc\x8a\x7c\xca\x22\xf5\x9e\xf9\xc5\x85\xe6\x92",
    .saltLen = ECE_SALT_LENGTH,
    .rawSenderPubKey =
      "\x04\xda\x11\x0d\xb6\xfc\xe0\x91\xa6\xf2\x0e\x59\xe4\x21\x71\xba"
      "\xb4\xaa\xb1\x75\x89\xd7\x52\x2d\x7d\x71\x16\x61\x52\xc4\xf3\x96"
      "\x3b\x09\x89\x03\x8d\x7b\x08\x11\xce\x1a\xab\x16\x1a\x43\x51\xbc"
      "\x06\xa9\x17\x08\x9e\x83\x3e\x90\xeb\x5a\xd7\x56\x8f\xf9\xae\x80"
      "\x75",
    .rawSenderPubKeyLen = ECE_WEBPUSH_PUBLIC_KEY_LENGTH,
    .rs = 4096,
  },
  {
    .desc = "Minimum record size and URL-safe alphabet",
    .cryptoKey =
      "dh=BAFJaH25cab8fVGNqEYvBnT7hYfFTMwW3sV5ZKwIgUrB0nZ-gPkz6-aNXEV8tEwSa"
      "tPF6Svwi2skAB_p3UajkCk",
    .encryption = "rs=3;salt=dxBnSx7NC_en0yWI6ulTnA",
    .salt = "\x77\x10\x67\x4b\x1e\xcd\x0b\xf7\xa7\xd3\x25\x88\xea\xe9\x53\x9c",
    .saltLen = ECE_SALT_LENGTH,
    .rawSenderPubKey =
      "\x04\x01\x49\x68\x7d\xb9\x71\xa6\xfc\x7d\x51\x8d\xa8\x46\x2f\x06"
      "\x74\xfb\x85\x87\xc5\x4c\xcc\x16\xde\xc5\x79\x64\xac\x08\x81\x4a"
      "\xc1\xd2\x76\x7e\x80\xf9\x33\xeb\xe6\x8d\x5c\x45\x7c\xb4\x4c\x12"
      "\x6a\xd3\xc5\xe9\x2b\xf0\x8b\x6b\x24\x00\x1f\xe9\xdd\x46\xa3\x90"
      "\x29",
    .rawSenderPubKeyLen = ECE_WEBPUSH_PUBLIC_KEY_LENGTH,
    .rs = ECE_AESGCM_MIN_RS,
  },
  {
    .desc = "Maximum record size",
    .cryptoKey =
      "dh=BChs7kRIVHGOgYK8h1VxYpG1wK60noh7kBLSjIYEetSM9sIVKVe0YxyqnFk5xtg_T"
      "RB4BHEouud-aAXtLLxva1E",
    .encryption = "rs=4294967279;salt=OkvTcnUJXXHJgeCc3g2mKg",
    .salt = "\x3a\x4b\xd3\x72\x75\x09\x5d\x71\xc9\x81\xe0\x9c\xde\x0d\xa6\x2a",
    .saltLen = ECE_SALT_LENGTH,
    .rawSenderPubKey =
      "\x04\x28\x6c\xee\x44\x48\x54\x71\x8e\x81\x82\xbc\x87\x55\x71\x62"
      "\x91\xb5\xc0\xae\xb4\x9e\x88\x7b\x90\x12\xd2\x8c\x86\x04\x7a\xd4"
      "\x8c\xf6\xc2\x15\x29\x57\xb4\x63\x1c\xaa\x9c\x59\x39\xc6\xd8\x3f"
      "\x4d\x10\x78\x04\x71\x28\xba\xe7\x7e\x68\x05\xed\x2c\xbc\x6f\x6b"
      "\x51",
    .rawSenderPubKeyLen = ECE_WEBPUSH_PUBLIC_KEY_LENGTH,
    .rs = UINT32_MAX - ECE_TAG_LENGTH,
  },
};

typedef struct webpush_aesgcm_extract_params_ok_test_s {
  const char* desc;
  const char* cryptoKey;
  const char* encryption;
  const char* salt;
  const char* rawSenderPubKey;
  size_t saltLen;
  size_t rawSenderPubKeyLen;
  uint32_t rs;
} webpush_aesgcm_extract_params_ok_test_t;

static webpush_aesgcm_extract_params_ok_test_t
  webpush_aesgcm_extract_params_ok_tests[] = {
    {
      .desc = "Multiple keys in Crypto-Key header",
      .cryptoKey = "keyid=p256dh;dh=Iy1Je2Kv11A,p256ecdsa=o2M8QfiEKuI",
      .encryption = "keyid=p256dh;salt=upk1yFkp1xI",
      .salt = "\xba\x99\x35\xc8\x59\x29\xd7\x12",
      .saltLen = 8,
      .rawSenderPubKey = "\x23\x2d\x49\x7b\x62\xaf\xd7\x50",
      .rawSenderPubKeyLen = 8,
      .rs = 4096,
    },
    {
      .desc = "Multiple keys in both headers",
      .cryptoKey = "keyid=a;dh=bX0VbuZy8HQ,dh=Iy1Je2Kv11A;keyid=p256dh",
      .encryption =
        "salt=upk1yFkp1xI;rs=48;keyid=p256dh,salt=U0DM1JsdIbU;keyid=a",
      .salt = "\xba\x99\x35\xc8\x59\x29\xd7\x12",
      .saltLen = 8,
      .rawSenderPubKey = "\x23\x2d\x49\x7b\x62\xaf\xd7\x50",
      .rawSenderPubKeyLen = 8,
      .rs = 48,
    },
    {
      .desc = "Exact key ID after a prefix match",
      .cryptoKey = "keyid=p256;dh=bX0VbuZy8HQ,keyid=p256dh;dh=Iy1Je2Kv11A",
      .encryption = "keyid=p256dh;salt=upk1yFkp1xI",
      .salt = "\xba\x99\x35\xc8\x59\x29\xd7\x12",
      .saltLen = 8,
      .rawSenderPubKey = "\x23\x2d\x49\x7b\x62\xaf\xd7\x50",
      .rawSenderPubKeyLen = 8,
      .rs = 4096,
    },
    {
      .desc = "Ignore prefixes of recognized parameter names",
      .cryptoKey = "keyid=p256dh;dh=Iy1Je2Kv11A;d=bX0VbuZy8HQ",
      .encryption = "keyid=p256dh;salt=upk1yFkp1xI;key=ignored;sal=ignored;r=6",
      .salt = "\xba\x99\x35\xc8\x59\x29\xd7\x12",
      .saltLen = 8,
      .rawSenderPubKey = "\x23\x2d\x49\x7b\x62\xaf\xd7\x50",
      .rawSenderPubKeyLen = 8,
      .rs = 4096,
    },
    {
      .desc = "Quoted key ID pair value",
      .cryptoKey = "dh=\"byfHbUffc-k\"",
      .encryption = "salt=C11AvAsp6Gc",
      .salt = "\x0b\x5d\x40\xbc\x0b\x29\xe8\x67",
      .saltLen = 8,
      .rawSenderPubKey = "\x6f\x27\xc7\x6d\x47\xdf\x73\xe9",
      .rawSenderPubKeyLen = 8,
      .rs = 4096,
    },
    {
      .desc = "Quoted salt pair value and rs = 24",
      .cryptoKey = "dh=ybuT4VDz-Bg",
      .encryption = "rs=24; salt=\"H7U7wcIoIKs\"",
      .salt = "\x1f\xb5\x3b\xc1\xc2\x28\x20\xab",
      .saltLen = 8,
      .rawSenderPubKey = "\xc9\xbb\x93\xe1\x50\xf3\xf8\x18",
      .rawSenderPubKeyLen = 8,
      .rs = 24,
    },
    {
      .desc = "Quoted minimum record size with leading zeros",
      .cryptoKey = "dh=Iy1Je2Kv11A",
      .encryption = "rs=\"0003\";salt=upk1yFkp1xI",
      .salt = "\xba\x99\x35\xc8\x59\x29\xd7\x12",
      .saltLen = 8,
      .rawSenderPubKey = "\x23\x2d\x49\x7b\x62\xaf\xd7\x50",
      .rawSenderPubKeyLen = 8,
      .rs = ECE_AESGCM_MIN_RS,
    },
    {
      .desc = "Maximum record size",
      .cryptoKey = "dh=Iy1Je2Kv11A",
      .encryption = "salt=upk1yFkp1xI;rs=4294967279",
      .salt = "\xba\x99\x35\xc8\x59\x29\xd7\x12",
      .saltLen = 8,
      .rawSenderPubKey = "\x23\x2d\x49\x7b\x62\xaf\xd7\x50",
      .rawSenderPubKeyLen = 8,
      .rs = UINT32_MAX - ECE_TAG_LENGTH,
    },
    {
      .desc = "Multiple keys, extra whitespace, strange key ID",
      .cryptoKey = " dh= \"ujIToeKunCY\" ,keyid = hello ; dh = I7p5M0yyP8A ",
      .encryption = "salt=ie_oYLhw7SI; keyid=\"hello\"; rs =6 , salt = "
                    "6NAh50bfJZc ;keyid=ujIToeKunCY ",
      .salt = "\x89\xef\xe8\x60\xb8\x70\xed\x22",
      .saltLen = 8,
      .rawSenderPubKey = "\x23\xba\x79\x33\x4c\xb2\x3f\xc0",
      .rawSenderPubKeyLen = 8,
      .rs = 6,
    },
    {
      // Invalid, but we don't check the entire `Crypto-Key` param once we see a
      // match.
      .desc = "Duplicate key ID in Crypto-Key",
      .cryptoKey = "keyid=a;keyid=b;dh=pbmv1QkcEDY",
      .encryption = "salt=Esao8aTBfIk;keyid=b",
      .salt = "\x12\xc6\xa8\xf1\xa4\xc1\x7c\x89",
      .saltLen = 8,
      .rawSenderPubKey = "\xa5\xb9\xaf\xd5\x09\x1c\x10\x36",
      .rawSenderPubKeyLen = 8,
      .rs = 4096,
    },
    {
      .desc = "Quoted pair values with Base64 padding",
      .cryptoKey = "dh=\"yAbnQuLS8wQaZA==\";keyid=a",
      .encryption = "salt=\"LrGfRMSObiU=\";rs=4",
      .salt = "\x2e\xb1\x9f\x44\xc4\x8e\x6e\x25",
      .saltLen = 8,
      .rawSenderPubKey = "\xc8\x06\xe7\x42\xe2\xd2\xf3\x04\x1a\x64",
      .rawSenderPubKeyLen = 10,
      .rs = 4,
    },
};

typedef struct webpush_aesgcm_extract_params_err_test_s {
  const char* desc;
  const char* cryptoKey;
  const char* encryption;
  size_t saltLen;
  size_t rawSenderPubKeyLen;
  int err;
} webpush_aesgcm_extract_params_err_test_t;

static webpush_aesgcm_extract_params_err_test_t
  webpush_aesgcm_extract_params_err_tests[] = {
    {
      .desc = "Invalid record size",
      .cryptoKey = "dh=pbmv1QkcEDY",
      .encryption = "salt=Esao8aTBfIk;rs=bad",
      .saltLen = 8,
      .rawSenderPubKeyLen = 8,
      .err = ECE_ERROR_INVALID_RS,
    },
    {
      .desc = "Record size with trailing non-digits",
      .cryptoKey = "dh=pbmv1QkcEDY",
      .encryption = "salt=Esao8aTBfIk;rs=24xyz",
      .saltLen = 8,
      .rawSenderPubKeyLen = 8,
      .err = ECE_ERROR_INVALID_RS,
    },
    {
      .desc = "Negative record size",
      .cryptoKey = "dh=pbmv1QkcEDY",
      .encryption = "salt=Esao8aTBfIk;rs=-24",
      .saltLen = 8,
      .rawSenderPubKeyLen = 8,
      .err = ECE_ERROR_INVALID_RS,
    },
    {
      .desc = "Record size below the minimum",
      .cryptoKey = "dh=pbmv1QkcEDY",
      .encryption = "salt=Esao8aTBfIk;rs=2",
      .saltLen = 8,
      .rawSenderPubKeyLen = 8,
      .err = ECE_ERROR_INVALID_RS,
    },
    {
      .desc = "Record size too large to add the tag",
      .cryptoKey = "dh=pbmv1QkcEDY",
      .encryption = "salt=Esao8aTBfIk;rs=4294967280",
      .saltLen = 8,
      .rawSenderPubKeyLen = 8,
      .err = ECE_ERROR_INVALID_RS,
    },
    {
      .desc = "Record size greater than UINT32_MAX",
      .cryptoKey = "dh=pbmv1QkcEDY",
      .encryption = "salt=Esao8aTBfIk;rs=4294967299",
      .saltLen = 8,
      .rawSenderPubKeyLen = 8,
      .err = ECE_ERROR_INVALID_RS,
    },
    {
      .desc = "Blank Crypto-Key header",
      .cryptoKey = " \t ",
      .encryption = "salt=Esao8aTBfIk",
      .saltLen = 8,
      .rawSenderPubKeyLen = 1,
      .err = ECE_ERROR_INVALID_CRYPTO_KEY_HEADER,
    },
    {
      .desc = "Empty Encryption header",
      .cryptoKey = "dh=pbmv1QkcEDY",
      .encryption = "",
      .saltLen = 1,
      .rawSenderPubKeyLen = 8,
      .err = ECE_ERROR_INVALID_ENCRYPTION_HEADER,
    },
    {
      .desc = "Crypto-Key missing pair value",
      .cryptoKey = "dh=",
      .encryption = "salt=Esao8aTBfIk",
      .saltLen = 8,
      .rawSenderPubKeyLen = 1,
      .err = ECE_ERROR_INVALID_CRYPTO_KEY_HEADER,
    },
    {
      .desc = "Encryption missing pair value with trailing whitespace",
      .cryptoKey = "dh=pbmv1QkcEDY",
      .encryption = "salt= ",
      .saltLen = 1,
      .rawSenderPubKeyLen = 8,
      .err = ECE_ERROR_INVALID_ENCRYPTION_HEADER,
    },
    {
      .desc = "Crypto-Key pair without value",
      .cryptoKey = "dh=pbmv1QkcEDY; keyid, dh=rqowftPcCVo",
      .encryption = "salt=Esao8aTBfIk",
      .saltLen = 8,
      .rawSenderPubKeyLen = 8,
      .err = ECE_ERROR_INVALID_CRYPTO_KEY_HEADER,
    },
    {
      .desc = "Encryption pair without value",
      .cryptoKey = "dh=pbmv1QkcEDY",
      .encryption = "rs; salt=Esao8aTBfIk",
      .saltLen = 8,
      .rawSenderPubKeyLen = 8,
      .err = ECE_ERROR_INVALID_ENCRYPTION_HEADER,
    },
    {
      .desc = "Crypto-Key missing pair name",
      .cryptoKey = "dh=pbmv1QkcEDY; =rqowftPcCVo",
      .encryption = "salt=Esao8aTBfIk",
      .saltLen = 8,
      .rawSenderPubKeyLen = 8,
      .err = ECE_ERROR_INVALID_CRYPTO_KEY_HEADER,
    },
    {
      .desc = "Encryption missing pair name",
      .cryptoKey = "dh=pbmv1QkcEDY",
      .encryption = "=Esao8aTBfIk",
      .saltLen = 8,
      .rawSenderPubKeyLen = 8,
      .err = ECE_ERROR_INVALID_ENCRYPTION_HEADER,
    },
    {
      .desc = "Whitespace in quoted Crypto-Key pair value",
      .cryptoKey = "dh=byfHbUffc-k; param=\" \"",
      .encryption = "salt=C11AvAsp6Gc",
      .saltLen = 8,
      .rawSenderPubKeyLen = 8,
      .err = ECE_ERROR_INVALID_CRYPTO_KEY_HEADER,
    },
    {
      .desc = "Empty quoted value in Encryption header",
      .cryptoKey = "dh=byfHbUffc-k",
      .encryption = "salt=\"\"; rs=6",
      .saltLen = 1,
      .rawSenderPubKeyLen = 8,
      .err = ECE_ERROR_INVALID_ENCRYPTION_HEADER,
    },
    {
      .desc = "Invalid character in Crypto-Key pair value",
      .cryptoKey = "dh==byfHbUffc-k",
      .encryption = "salt=C11AvAsp6Gc",
      .saltLen = 8,
      .rawSenderPubKeyLen = 8,
      .err = ECE_ERROR_INVALID_CRYPTO_KEY_HEADER,
    },
    {
      .desc = "Invalid character in Encryption pair name",
      .cryptoKey = "dh=byfHbUffc-k",
      .encryption = "sa!t=C11AvAsp6Gc",
      .saltLen = 8,
      .rawSenderPubKeyLen = 8,
      .err = ECE_ERROR_INVALID_ENCRYPTION_HEADER,
    },
    {
      .desc = "Leading , in Crypto-Key header",
      .cryptoKey = ",dh=byfHbUffc-k",
      .encryption = "salt=C11AvAsp6Gc",
      .saltLen = 8,
      .rawSenderPubKeyLen = 8,
      .err = ECE_ERROR_INVALID_CRYPTO_KEY_HEADER,
    },
    {
      .desc = "Trailing ; in Crypto-Key header",
      .cryptoKey = "dh=byfHbUffc-k;",
      .encryption = "salt=C11AvAsp6Gc",
      .saltLen = 8,
      .rawSenderPubKeyLen = 8,
      .err = ECE_ERROR_INVALID_CRYPTO_KEY_HEADER,
    },
    {
      .desc = "Leading ; in Encryption header",
      .cryptoKey = "dh=byfHbUffc-k",
      .encryption = "; salt=C11AvAsp6Gc",
      .saltLen = 8,
      .rawSenderPubKeyLen = 8,
      .err = ECE_ERROR_INVALID_ENCRYPTION_HEADER,
    },
    {
      .desc = "Trailing , in Encryption header",
      .cryptoKey = "dh=byfHbUffc-k",
      .encryption = "salt=C11AvAsp6Gc,",
      .saltLen = 8,
      .rawSenderPubKeyLen = 8,
      .err = ECE_ERROR_INVALID_ENCRYPTION_HEADER,
    },
    {
      .desc = "Unterminated quoted value in Encryption header",
      .cryptoKey = "dh=byfHbUffc-k",
      .encryption = "rs=6; salt=\"C11AvAsp6Gc",
      .saltLen = 8,
      .rawSenderPubKeyLen = 8,
      .err = ECE_ERROR_INVALID_ENCRYPTION_HEADER,
    },
    {
      .desc = "Invalid quoted name in Crypto-Key header",
      .cryptoKey = "\"dh\"=\"byfHbUffc-k\"",
      .encryption = "salt=C11AvAsp6Gc",
      .saltLen = 8,
      .rawSenderPubKeyLen = 8,
      .err = ECE_ERROR_INVALID_CRYPTO_KEY_HEADER,
    },
    {
      .desc = "Invalid quoted name in Encryption header",
      .cryptoKey = "dh=byfHbUffc-k",
      .encryption = "\"salt\"=C11AvAsp6Gc",
      .saltLen = 8,
      .rawSenderPubKeyLen = 8,
      .err = ECE_ERROR_INVALID_ENCRYPTION_HEADER,
    },
    {
      .desc = "Mismatched key IDs",
      .cryptoKey = "keyid=p256dh;dh=pbmv1QkcEDY",
      .encryption = "keyid=different;salt=Esao8aTBfIk",
      .saltLen = 8,
      .rawSenderPubKeyLen = 8,
      .err = ECE_ERROR_INVALID_DH,
    },
    {
      .desc = "Multiple mismatched key IDs",
      .cryptoKey = "keyid=a;dh=bX0VbuZy8HQ,dh=Iy1Je2Kv11A;keyid=b",
      .encryption = "salt=upk1yFkp1xI;rs=48;keyid=c,salt=U0DM1JsdIbU;keyid=d",
      .saltLen = 8,
      .rawSenderPubKeyLen = 8,
      .err = ECE_ERROR_INVALID_DH,
    },
    {
      .desc = "Key ID with matching pair value, wrong pair name",
      .cryptoKey = "p256dh=p256dh;dh=pbmv1QkcEDY",
      .encryption = "keyid=p256dh;salt=Esao8aTBfIk",
      .saltLen = 8,
      .rawSenderPubKeyLen = 8,
      .err = ECE_ERROR_INVALID_DH,
    },
    {
      .desc = "Invalid Base64url-encoded salt",
      .cryptoKey = "dh=pbmv1QkcEDY",
      .encryption = "salt=99999",
      .saltLen = 3,
      .rawSenderPubKeyLen = 8,
      .err = ECE_ERROR_INVALID_SALT,
    },
    {
      .desc = "Invalid Base64url-encoded dh pair value",
      .cryptoKey = "dh=zzzzz",
      .encryption = "salt=Esao8aTBfIk",
      .saltLen = 8,
      .rawSenderPubKeyLen = 3,
      .err = ECE_ERROR_INVALID_DH,
    },
    {
      .desc = "Invalid character at end of salt pair name",
      .cryptoKey = "dh=pbmv1QkcEDY",
      .encryption = "salt !=Esao8aTBfIk",
      .saltLen = 8,
      .rawSenderPubKeyLen = 8,
      .err = ECE_ERROR_INVALID_ENCRYPTION_HEADER,
    },
    {
      .desc = "Invalid character at end of salt",
      .cryptoKey = "dh=pbmv1QkcEDY",
      .encryption = "salt=Esao8aTBfIk!",
      .saltLen = 8,
      .rawSenderPubKeyLen = 8,
      .err = ECE_ERROR_INVALID_ENCRYPTION_HEADER,
    },
    {
      .desc = "Invalid character after quoted dh pair value",
      .cryptoKey = "dh=\"pbmv1QkcEDY\"!",
      .encryption = "salt=Esao8aTBfIk",
      .saltLen = 8,
      .rawSenderPubKeyLen = 8,
      .err = ECE_ERROR_INVALID_CRYPTO_KEY_HEADER,
    },
    {
      .desc = "Duplicate key ID in Encryption header",
      .cryptoKey = "keyid=b;dh=pbmv1QkcEDY",
      .encryption = "keyid=a;salt=Esao8aTBfIk;keyid=b",
      .saltLen = 8,
      .rawSenderPubKeyLen = 8,
      .err = ECE_ERROR_INVALID_ENCRYPTION_HEADER,
    },
    {
      .desc = "Duplicate record size in Encryption header",
      .cryptoKey = "dh=pbmv1QkcEDY",
      .encryption = "rs=5;salt=Esao8aTBfIk;rs=10",
      .saltLen = 8,
      .rawSenderPubKeyLen = 8,
      .err = ECE_ERROR_INVALID_ENCRYPTION_HEADER,
    },
    {
      .desc = "Duplicate salt in Encryption header",
      .cryptoKey = "dh=pbmv1QkcEDY",
      .encryption = "salt=Esao8aTBfIk; salt=Esao8aTBfIk",
      .saltLen = 8,
      .rawSenderPubKeyLen = 8,
      .err = ECE_ERROR_INVALID_ENCRYPTION_HEADER,
    },
    {
      .desc = "Missing salt in Encryption header",
      .cryptoKey = "dh=pbmv1QkcEDY",
      .encryption = "rs=5",
      .saltLen = 1,
      .rawSenderPubKeyLen = 8,
      .err = ECE_ERROR_INVALID_SALT,
    },
    {
      .desc = "Unquoted dh with Base64 padding",
      .cryptoKey = "dh=yAbnQuLS8wQaZA==; keyid=a",
      .encryption = "salt=\"LrGfRMSObiU=\"",
      .saltLen = 8,
      .rawSenderPubKeyLen = 10,
      .err = ECE_ERROR_INVALID_CRYPTO_KEY_HEADER,
    },
    {
      .desc = "Unquoted salt with Base64 padding",
      .cryptoKey = "dh=\"yAbnQuLS8wQaZA==\";keyid=a",
      .encryption = "salt=LrGfRMSObiU=",
      .saltLen = 8,
      .rawSenderPubKeyLen = 10,
      .err = ECE_ERROR_INVALID_ENCRYPTION_HEADER,
    },
};

typedef struct aes128gcm_extract_params_test_s {
  const char* desc;
  const uint8_t* payload;
  size_t payloadLen;
  int err;
  uint32_t rs;
  size_t keyIdLen;
  size_t ciphertextLen;
} aes128gcm_extract_params_test_t;

// Only the header is parsed; the key ID and ciphertext are opaque bytes.
static const uint8_t noKeyId[ECE_AES128GCM_HEADER_LENGTH + 1] = {
  [ECE_SALT_LENGTH + 3] = ECE_AES128GCM_MIN_RS,
};
static const uint8_t withKeyId[] = {
  [ECE_SALT_LENGTH] = 0x01, 0x02, 0x03, 0x04, 3, 'a', 0, 'b', 0xca, 0xfe,
};
static const uint8_t maxKeyId[ECE_AES128GCM_HEADER_LENGTH +
                              ECE_AES128GCM_MAX_KEY_ID_LENGTH + 1] = {
  [ECE_SALT_LENGTH + 2] = 0x10,
  [ECE_SALT_LENGTH + 4] = ECE_AES128GCM_MAX_KEY_ID_LENGTH,
};
static const uint8_t invalidRs[ECE_AES128GCM_HEADER_LENGTH + 1] = {
  [ECE_SALT_LENGTH + 3] = ECE_AES128GCM_MIN_RS - 1,
};

static aes128gcm_extract_params_test_t aes128gcm_extract_params_tests[] = {
  {
    .desc = "No key ID",
    .payload = noKeyId,
    .payloadLen = sizeof(noKeyId),
    .err = ECE_OK,
    .rs = ECE_AES128GCM_MIN_RS,
    .keyIdLen = 0,
    .ciphertextLen = 1,
  },
  {
    .desc = "Binary key ID",
    .payload = withKeyId,
    .payloadLen = sizeof(withKeyId),
    .err = ECE_OK,
    .rs = 0x01020304,
    .keyIdLen = 3,
    .ciphertextLen = 2,
  },
  {
    .desc = "Maximum key ID",
    .payload = maxKeyId,
    .payloadLen = sizeof(maxKeyId),
    .err = ECE_OK,
    .rs = 4096,
    .keyIdLen = ECE_AES128GCM_MAX_KEY_ID_LENGTH,
    .ciphertextLen = 1,
  },
  {
    .desc = "Short fixed header",
    .payload = noKeyId,
    .payloadLen = ECE_AES128GCM_HEADER_LENGTH - 1,
    .err = ECE_ERROR_SHORT_HEADER,
  },
  {
    .desc = "Truncated key ID",
    .payload = withKeyId,
    .payloadLen = ECE_AES128GCM_HEADER_LENGTH + 2,
    .err = ECE_ERROR_SHORT_HEADER,
  },
  {
    .desc = "Invalid record size",
    .payload = invalidRs,
    .payloadLen = sizeof(invalidRs),
    .err = ECE_ERROR_INVALID_RS,
  },
  {
    .desc = "Missing ciphertext",
    .payload = withKeyId,
    .payloadLen = ECE_AES128GCM_HEADER_LENGTH + 3,
    .err = ECE_ERROR_ZERO_CIPHERTEXT,
  },
};

typedef enum {
  ECE_HEADER_QUERY,
  ECE_HEADER_EXACT,
  ECE_HEADER_SPARE,
  ECE_HEADER_SHORT,
} header_capacity_t;

typedef struct webpush_aesgcm_header_buffer_test_s {
  const char* desc;
  header_capacity_t cryptoKeyCapacity;
  header_capacity_t encryptionCapacity;
  int err;
} webpush_aesgcm_header_buffer_test_t;

static webpush_aesgcm_header_buffer_test_t
  webpush_aesgcm_header_buffer_tests[] = {
    {
      .desc = "Query both lengths",
      .cryptoKeyCapacity = ECE_HEADER_QUERY,
      .encryptionCapacity = ECE_HEADER_QUERY,
      .err = ECE_OK,
    },
    {
      .desc = "Query Crypto-Key length",
      .cryptoKeyCapacity = ECE_HEADER_QUERY,
      .encryptionCapacity = ECE_HEADER_EXACT,
      .err = ECE_OK,
    },
    {
      .desc = "Query Encryption length",
      .cryptoKeyCapacity = ECE_HEADER_EXACT,
      .encryptionCapacity = ECE_HEADER_QUERY,
      .err = ECE_OK,
    },
    {
      .desc = "Exact fit",
      .cryptoKeyCapacity = ECE_HEADER_EXACT,
      .encryptionCapacity = ECE_HEADER_EXACT,
      .err = ECE_OK,
    },
    {
      .desc = "Spare capacity",
      .cryptoKeyCapacity = ECE_HEADER_SPARE,
      .encryptionCapacity = ECE_HEADER_SPARE,
      .err = ECE_OK,
    },
    {
      .desc = "Short Crypto-Key",
      .cryptoKeyCapacity = ECE_HEADER_SHORT,
      .encryptionCapacity = ECE_HEADER_EXACT,
      .err = ECE_ERROR_OUT_OF_MEMORY,
    },
    {
      .desc = "Short Encryption",
      .cryptoKeyCapacity = ECE_HEADER_EXACT,
      .encryptionCapacity = ECE_HEADER_SHORT,
      .err = ECE_ERROR_OUT_OF_MEMORY,
    },
};

void
test_aes128gcm_payload_extract_params(void) {
  size_t length = sizeof(aes128gcm_extract_params_tests) /
                  sizeof(aes128gcm_extract_params_test_t);
  for (size_t i = 0; i < length; i++) {
    aes128gcm_extract_params_test_t t = aes128gcm_extract_params_tests[i];

    const uint8_t* salt;
    const uint8_t* keyId = t.payload;
    const uint8_t* ciphertext;
    size_t saltLen, keyIdLen, ciphertextLen;
    uint32_t rs;
    int err = ece_aes128gcm_payload_extract_params(
      t.payload, t.payloadLen, &salt, &saltLen, &keyId, &keyIdLen, &rs,
      &ciphertext, &ciphertextLen);
    ece_assert(err == t.err, "Got %d extracting params for `%s`; want %d", err,
               t.desc, t.err);
    if (err) {
      continue;
    }

    const uint8_t* headerEnd = t.payload + ECE_AES128GCM_HEADER_LENGTH;
    ece_assert(salt == t.payload && saltLen == ECE_SALT_LENGTH,
               "Wrong salt for `%s`", t.desc);
    ece_assert(rs == t.rs, "Got rs = %" PRIu32 " for `%s`; want %" PRIu32, rs,
               t.desc, t.rs);
    ece_assert(keyId == (t.keyIdLen ? headerEnd : NULL) &&
                 keyIdLen == t.keyIdLen,
               "Wrong key ID for `%s`", t.desc);
    ece_assert(ciphertext == headerEnd + t.keyIdLen &&
                 ciphertextLen == t.ciphertextLen,
               "Wrong ciphertext for `%s`", t.desc);
  }
}

static size_t
ece_test_header_capacity(header_capacity_t capacity, size_t length) {
  const size_t capacities[] = {
    [ECE_HEADER_QUERY] = 0,
    [ECE_HEADER_EXACT] = length,
    [ECE_HEADER_SPARE] = length + 1,
    [ECE_HEADER_SHORT] = length - 1,
  };
  return capacities[capacity];
}

static void
test_webpush_aesgcm_header_buffers(webpush_aesgcm_from_params_test_t t) {
  size_t keyLen = strlen(t.cryptoKey);
  size_t encLen = strlen(t.encryption);
  size_t length = sizeof(webpush_aesgcm_header_buffer_tests) /
                  sizeof(webpush_aesgcm_header_buffer_test_t);
  for (size_t i = 0; i < length; i++) {
    webpush_aesgcm_header_buffer_test_t c =
      webpush_aesgcm_header_buffer_tests[i];

    size_t cryptoKeyLen = ece_test_header_capacity(c.cryptoKeyCapacity, keyLen);
    size_t encryptionLen =
      ece_test_header_capacity(c.encryptionCapacity, encLen);
    char* cryptoKey = cryptoKeyLen ? malloc(cryptoKeyLen) : NULL;
    char* encryption = encryptionLen ? malloc(encryptionLen) : NULL;
    ece_assert((!cryptoKeyLen || cryptoKey) && (!encryptionLen || encryption),
               "Failed to allocate headers for `%s` (%s)", t.desc, c.desc);

    // Neither header should be null-terminated, even with spare capacity.
    if (c.cryptoKeyCapacity == ECE_HEADER_SPARE) {
      cryptoKey[keyLen] = '!';
    }
    if (c.encryptionCapacity == ECE_HEADER_SPARE) {
      encryption[encLen] = '!';
    }

    int err = ece_webpush_aesgcm_headers_from_params(
      t.salt, t.saltLen, t.rawSenderPubKey, t.rawSenderPubKeyLen, t.rs,
      cryptoKey, &cryptoKeyLen, encryption, &encryptionLen);
    ece_assert(err == c.err, "Got %d for `%s` (%s); want %d", err, t.desc,
               c.desc, c.err);
    if (!err) {
      ece_assert(cryptoKeyLen == keyLen,
                 "Got Crypto-Key length %zu for `%s` (%s); want %zu",
                 cryptoKeyLen, t.desc, c.desc, keyLen);
      ece_assert(encryptionLen == encLen,
                 "Got Encryption length %zu for `%s` (%s); want %zu",
                 encryptionLen, t.desc, c.desc, encLen);
      ece_assert(!cryptoKey || !memcmp(cryptoKey, t.cryptoKey, keyLen),
                 "Wrong Crypto-Key for `%s` (%s)", t.desc, c.desc);
      ece_assert(!encryption || !memcmp(encryption, t.encryption, encLen),
                 "Wrong Encryption for `%s` (%s)", t.desc, c.desc);
      ece_assert(c.cryptoKeyCapacity != ECE_HEADER_SPARE ||
                   cryptoKey[keyLen] == '!',
                 "Wrote past Crypto-Key for `%s`", t.desc);
      ece_assert(c.encryptionCapacity != ECE_HEADER_SPARE ||
                   encryption[encLen] == '!',
                 "Wrote past Encryption for `%s`", t.desc);
    }
    free(cryptoKey);
    free(encryption);
  }
}

void
test_webpush_aesgcm_headers_from_params(void) {
  size_t length = sizeof(webpush_aesgcm_from_params_tests) /
                  sizeof(webpush_aesgcm_from_params_test_t);
  for (size_t i = 0; i < length; i++) {
    webpush_aesgcm_from_params_test_t t = webpush_aesgcm_from_params_tests[i];
    test_webpush_aesgcm_header_buffers(t);
  }
}

void
test_webpush_aesgcm_headers_extract_params_ok(void) {
  size_t length = sizeof(webpush_aesgcm_extract_params_ok_tests) /
                  sizeof(webpush_aesgcm_extract_params_ok_test_t);
  for (size_t i = 0; i < length; i++) {
    webpush_aesgcm_extract_params_ok_test_t t =
      webpush_aesgcm_extract_params_ok_tests[i];

    uint8_t* salt = calloc(t.saltLen, sizeof(uint8_t));
    uint32_t rs;
    uint8_t* rawSenderPubKey = calloc(t.rawSenderPubKeyLen, sizeof(uint8_t));
    int err = ece_webpush_aesgcm_headers_extract_params(
      t.cryptoKey, t.encryption, salt, t.saltLen, rawSenderPubKey,
      t.rawSenderPubKeyLen, &rs);

    ece_assert(!err, "Got %d extracting params for `%s`", err, t.desc);
    ece_assert(!memcmp(salt, t.salt, t.saltLen), "Wrong salt for `%s`", t.desc);
    ece_assert(rs == t.rs, "Got rs = %" PRIu32 " for `%s`; want %" PRIu32, rs,
               t.desc, t.rs);
    ece_assert(
      !memcmp(rawSenderPubKey, t.rawSenderPubKey, t.rawSenderPubKeyLen),
      "Wrong public key for `%s`", t.desc);

    free(salt);
    free(rawSenderPubKey);
  }
}

void
test_webpush_aesgcm_headers_extract_params_err(void) {
  size_t length = sizeof(webpush_aesgcm_extract_params_err_tests) /
                  sizeof(webpush_aesgcm_extract_params_err_test_t);
  for (size_t i = 0; i < length; i++) {
    webpush_aesgcm_extract_params_err_test_t t =
      webpush_aesgcm_extract_params_err_tests[i];

    uint8_t* salt = calloc(t.saltLen, sizeof(uint8_t));
    uint32_t rs;
    uint8_t* rawSenderPubKey = calloc(t.rawSenderPubKeyLen, sizeof(uint8_t));
    int err = ece_webpush_aesgcm_headers_extract_params(
      t.cryptoKey, t.encryption, salt, t.saltLen, rawSenderPubKey,
      t.rawSenderPubKeyLen, &rs);

    ece_assert(err == t.err, "Got %d extracting params for `%s`; want %d", err,
               t.desc, t.err);

    free(salt);
    free(rawSenderPubKey);
  }
}
