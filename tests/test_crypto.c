/*
 * test_crypto.c
 *
 * Known-answer tests (KATs) for the crypto module. Every KAT vector
 * below was generated and independently verified in Python (using the
 * `cryptography` library, which is itself OpenSSL-backed) BEFORE being
 * pasted here -- see docs/DeveloperNotes.md for how, and why that
 * matters more than it might seem: a hand-typed "expected" value in a
 * test is only as trustworthy as the person who typed it.
 *
 * This is a small hand-rolled runner, not an external test framework --
 * a deliberate project decision (see Architecture.md) to keep the
 * dependency list short while the codebase is still this size.
 */

#include <stdio.h>
#include <string.h>
#include <stdbool.h>
#include "../crypto/crypto_types.h"
#include "../crypto/aes_gcm.h"
#include "../crypto/kdf.h"
#include "../crypto/rng.h"
#include "../crypto/secure_mem.h"
#include "test_support.h"
#include "test_runner.h"

static int g_testsRun = 0;
static int g_testsPassed = 0;

/* ------------------------------------------------------------------ */
/* Known-answer vectors, generated and verified in Python.             */
/* ------------------------------------------------------------------ */
// ===== AES-256-GCM KAT =====
static const unsigned char KAT_AES_KEY[32] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f };
static const unsigned char KAT_AES_NONCE[12] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b };
static const unsigned char KAT_AES_AAD[21] = { 0x46, 0x6f, 0x6c, 0x64, 0x65, 0x72, 0x4c, 0x6f, 0x63, 0x6b, 0x65, 0x72, 0x2d, 0x41, 0x41, 0x44, 0x2d, 0x74, 0x65, 0x73, 0x74 };
static const unsigned char KAT_AES_PLAINTEXT[43] = { 0x54, 0x68, 0x65, 0x20, 0x71, 0x75, 0x69, 0x63, 0x6b, 0x20, 0x62, 0x72, 0x6f, 0x77, 0x6e, 0x20, 0x66, 0x6f, 0x78, 0x20, 0x6a, 0x75, 0x6d, 0x70, 0x73, 0x20, 0x6f, 0x76, 0x65, 0x72, 0x20, 0x74, 0x68, 0x65, 0x20, 0x6c, 0x61, 0x7a, 0x79, 0x20, 0x64, 0x6f, 0x67 };
static const unsigned char KAT_AES_CIPHERTEXT[43] = { 0x13, 0x6a, 0xb3, 0x3b, 0xb4, 0x90, 0xab, 0x78, 0xe6, 0x61, 0xf5, 0xf9, 0xde, 0x9e, 0x16, 0x4d, 0xe5, 0xb9, 0xff, 0x14, 0x9a, 0x0e, 0x32, 0x0c, 0x4b, 0x47, 0x8a, 0xf3, 0x78, 0x1b, 0x20, 0xc6, 0x69, 0x75, 0x8e, 0x90, 0xce, 0xbb, 0x6b, 0xb8, 0x10, 0xcb, 0x18 };
static const unsigned char KAT_AES_TAG[16] = { 0x78, 0x1a, 0xfd, 0x19, 0xf9, 0x0a, 0x98, 0x80, 0xbf, 0xed, 0x10, 0xc5, 0x24, 0xb4, 0x3d, 0x8c };
// verified: round-trip decrypt matches plaintext: True
// verified: flipped last tag byte correctly raises auth failure: True

// ===== PBKDF2-HMAC-SHA256 KAT =====
static const unsigned char KAT_PBKDF2_PASSWORD[25] = { 0x43, 0x6f, 0x72, 0x72, 0x65, 0x63, 0x74, 0x48, 0x6f, 0x72, 0x73, 0x65, 0x42, 0x61, 0x74, 0x74, 0x65, 0x72, 0x79, 0x53, 0x74, 0x61, 0x70, 0x6c, 0x65 };
static const unsigned int KAT_PBKDF2_ITERATIONS = 100000;
static const unsigned char KAT_PBKDF2_SALT[16] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
static const unsigned char KAT_PBKDF2_EXPECTED_KEY[32] = { 0x34, 0xfb, 0x80, 0xb7, 0x1e, 0x34, 0x76, 0x87, 0x96, 0x82, 0xa8, 0x3f, 0x1d, 0xe5, 0xa6, 0x10, 0x16, 0x9b, 0x37, 0x2d, 0xb8, 0xa2, 0x60, 0x59, 0xc0, 0x00, 0x1b, 0xef, 0x38, 0xa4, 0xc7, 0x3d };

// ===== HKDF-SHA256 expand-only KAT (chained from PBKDF2 output above) =====
/* Note: the "FolderLocker-v1-verify" / "FolderLocker-v1-payload" info
 * strings are used directly as C string literals in the tests below
 * (Kdf_DeriveSubkey takes a `const char*`) -- no byte-array form of
 * them is needed. */
static const unsigned char KAT_HKDF_EXPECTED_SUBKEY_VERIFY[32] = { 0x2b, 0x0e, 0x4d, 0xad, 0x62, 0xa3, 0x4c, 0x1a, 0xdc, 0xdd, 0xd9, 0xf8, 0x4e, 0x88, 0xb4, 0x15, 0x52, 0x37, 0xc4, 0x33, 0x3a, 0xca, 0x43, 0x1d, 0x4d, 0x57, 0x91, 0x68, 0x49, 0x55, 0x02, 0x0a };
static const unsigned char KAT_HKDF_EXPECTED_SUBKEY_PAYLOAD[32] = { 0x8f, 0xa9, 0x00, 0xe1, 0x16, 0x2a, 0x62, 0xa3, 0x05, 0xa2, 0x36, 0x5b, 0xf2, 0x92, 0x47, 0xef, 0x40, 0x68, 0x36, 0xcf, 0xda, 0x3e, 0x42, 0x60, 0xd1, 0x7f, 0x70, 0x3d, 0xee, 0x44, 0x98, 0x7a };
// verified: subkeys with different info strings differ: True

// ===== AES-256-GCM empty-plaintext KAT (empty file edge case) =====
static const unsigned char KAT_AES_EMPTY_NONCE[12] = { 0x0b, 0x0a, 0x09, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x00 };
static const unsigned char KAT_AES_EMPTY_TAG[16] = { 0x03, 0xb8, 0x62, 0x3b, 0x82, 0x65, 0x84, 0x1f, 0xe0, 0xa8, 0x71, 0x84, 0x8f, 0x2b, 0xd0, 0xbb };
// (ciphertext is zero-length; nothing to array-ify. verified round trip on empty plaintext: True)

/* ------------------------------------------------------------------ */
/* Tests                                                                */
/* ------------------------------------------------------------------ */

static void Test_AesGcm_KnownAnswer(void)
{
    printf("AesGcm_KnownAnswer:\n");

    unsigned char ciphertext[sizeof(KAT_AES_PLAINTEXT)];
    unsigned char tag[FL_GCM_TAG_LEN];

    CryptoStatus encStatus = AesGcm_Encrypt(
        KAT_AES_KEY, KAT_AES_NONCE,
        KAT_AES_AAD, sizeof(KAT_AES_AAD),
        KAT_AES_PLAINTEXT, sizeof(KAT_AES_PLAINTEXT),
        ciphertext, tag);

    TEST_CHECK(encStatus == CRYPTO_OK, "encrypt returns CRYPTO_OK");
    TEST_CHECK(TestSupport_BytesEqual(ciphertext, KAT_AES_CIPHERTEXT, sizeof(KAT_AES_CIPHERTEXT)),
               "ciphertext matches known-answer vector");
    TEST_CHECK(TestSupport_BytesEqual(tag, KAT_AES_TAG, FL_GCM_TAG_LEN),
               "tag matches known-answer vector");

    unsigned char recovered[sizeof(KAT_AES_PLAINTEXT)];
    CryptoStatus decStatus = AesGcm_Decrypt(
        KAT_AES_KEY, KAT_AES_NONCE,
        KAT_AES_AAD, sizeof(KAT_AES_AAD),
        KAT_AES_CIPHERTEXT, sizeof(KAT_AES_CIPHERTEXT),
        KAT_AES_TAG, recovered);

    TEST_CHECK(decStatus == CRYPTO_OK, "decrypt returns CRYPTO_OK");
    TEST_CHECK(TestSupport_BytesEqual(recovered, KAT_AES_PLAINTEXT, sizeof(KAT_AES_PLAINTEXT)),
               "decrypted plaintext matches original");
}

static void Test_AesGcm_TamperDetection(void)
{
    printf("AesGcm_TamperDetection:\n");

    /* Flip the last byte of the known-good tag and confirm decryption
     * is rejected -- this is the single most important property of
     * authenticated encryption, so it gets its own dedicated test
     * rather than being an afterthought inside the happy-path test. */
    unsigned char tamperedTag[FL_GCM_TAG_LEN];
    memcpy(tamperedTag, KAT_AES_TAG, FL_GCM_TAG_LEN);
    tamperedTag[FL_GCM_TAG_LEN - 1] ^= 0xFF;

    unsigned char plaintextOut[sizeof(KAT_AES_PLAINTEXT)];
    /* Poison the output buffer first so we can tell "zeroed by us" apart
     * from "happened to already be zero." */
    memset(plaintextOut, 0xAA, sizeof(plaintextOut));

    CryptoStatus status = AesGcm_Decrypt(
        KAT_AES_KEY, KAT_AES_NONCE,
        KAT_AES_AAD, sizeof(KAT_AES_AAD),
        KAT_AES_CIPHERTEXT, sizeof(KAT_AES_CIPHERTEXT),
        tamperedTag, plaintextOut);

    TEST_CHECK(status == CRYPTO_ERR_AUTH_FAILED,
               "tampered tag is rejected with CRYPTO_ERR_AUTH_FAILED");
    TEST_CHECK(TestSupport_IsAllZero(plaintextOut, sizeof(plaintextOut)),
               "plaintext buffer is zeroed on auth failure, not left with partial output");

    /* Also confirm tampering with the ciphertext itself (not just the
     * tag) is caught, using the correct tag. */
    unsigned char tamperedCiphertext[sizeof(KAT_AES_CIPHERTEXT)];
    memcpy(tamperedCiphertext, KAT_AES_CIPHERTEXT, sizeof(KAT_AES_CIPHERTEXT));
    tamperedCiphertext[0] ^= 0xFF;

    status = AesGcm_Decrypt(
        KAT_AES_KEY, KAT_AES_NONCE,
        KAT_AES_AAD, sizeof(KAT_AES_AAD),
        tamperedCiphertext, sizeof(tamperedCiphertext),
        KAT_AES_TAG, plaintextOut);

    TEST_CHECK(status == CRYPTO_ERR_AUTH_FAILED,
               "tampered ciphertext is rejected with CRYPTO_ERR_AUTH_FAILED");

    /* And tampering with the AAD (context that's authenticated but not
     * encrypted) must also be caught. */
    unsigned char wrongAad[sizeof(KAT_AES_AAD)];
    memcpy(wrongAad, KAT_AES_AAD, sizeof(KAT_AES_AAD));
    wrongAad[0] ^= 0xFF;

    status = AesGcm_Decrypt(
        KAT_AES_KEY, KAT_AES_NONCE,
        wrongAad, sizeof(wrongAad),
        KAT_AES_CIPHERTEXT, sizeof(KAT_AES_CIPHERTEXT),
        KAT_AES_TAG, plaintextOut);

    TEST_CHECK(status == CRYPTO_ERR_AUTH_FAILED,
               "mismatched AAD is rejected with CRYPTO_ERR_AUTH_FAILED");
}

static void Test_AesGcm_EmptyPlaintext(void)
{
    printf("AesGcm_EmptyPlaintext:\n");

    /* The empty-file edge case: plaintextLen == 0. Must not crash on
     * NULL plaintext/ciphertext pointers, and must still produce a
     * verifiable tag. */
    unsigned char tag[FL_GCM_TAG_LEN];
    CryptoStatus encStatus = AesGcm_Encrypt(
        KAT_AES_KEY, KAT_AES_EMPTY_NONCE,
        KAT_AES_AAD, sizeof(KAT_AES_AAD),
        NULL, 0,
        NULL, tag);

    TEST_CHECK(encStatus == CRYPTO_OK, "encrypting zero-length plaintext returns CRYPTO_OK");
    TEST_CHECK(TestSupport_BytesEqual(tag, KAT_AES_EMPTY_TAG, FL_GCM_TAG_LEN),
               "empty-plaintext tag matches known-answer vector");

    CryptoStatus decStatus = AesGcm_Decrypt(
        KAT_AES_KEY, KAT_AES_EMPTY_NONCE,
        KAT_AES_AAD, sizeof(KAT_AES_AAD),
        NULL, 0,
        KAT_AES_EMPTY_TAG, NULL);

    TEST_CHECK(decStatus == CRYPTO_OK, "decrypting zero-length ciphertext returns CRYPTO_OK");
}

static void Test_Pbkdf2_KnownAnswer(void)
{
    printf("Pbkdf2_KnownAnswer:\n");

    unsigned char masterKey[FL_MASTER_KEY_LEN];
    CryptoStatus status = Kdf_DeriveMasterKey(
        (const char*)KAT_PBKDF2_PASSWORD, sizeof(KAT_PBKDF2_PASSWORD),
        KAT_PBKDF2_SALT, KAT_PBKDF2_ITERATIONS,
        masterKey);

    TEST_CHECK(status == CRYPTO_OK, "PBKDF2 derivation returns CRYPTO_OK");
    TEST_CHECK(TestSupport_BytesEqual(masterKey, KAT_PBKDF2_EXPECTED_KEY, FL_MASTER_KEY_LEN),
               "derived master key matches known-answer vector");
}

static void Test_Hkdf_DomainSeparation(void)
{
    printf("Hkdf_DomainSeparation:\n");

    /* Chain from the PBKDF2 vector above -- this exercises the real
     * password -> master key -> subkey pipeline end to end, not HKDF
     * in isolation. */
    unsigned char masterKey[FL_MASTER_KEY_LEN];
    Kdf_DeriveMasterKey((const char*)KAT_PBKDF2_PASSWORD, sizeof(KAT_PBKDF2_PASSWORD),
                         KAT_PBKDF2_SALT, KAT_PBKDF2_ITERATIONS, masterKey);

    unsigned char subkeyVerify[FL_AES256_KEY_LEN];
    unsigned char subkeyPayload[FL_AES256_KEY_LEN];

    CryptoStatus s1 = Kdf_DeriveSubkey(masterKey, "FolderLocker-v1-verify", subkeyVerify);
    CryptoStatus s2 = Kdf_DeriveSubkey(masterKey, "FolderLocker-v1-payload", subkeyPayload);

    TEST_CHECK(s1 == CRYPTO_OK && s2 == CRYPTO_OK, "both subkey derivations return CRYPTO_OK");
    TEST_CHECK(TestSupport_BytesEqual(subkeyVerify, KAT_HKDF_EXPECTED_SUBKEY_VERIFY, FL_AES256_KEY_LEN),
               "'verify' subkey matches known-answer vector");
    TEST_CHECK(TestSupport_BytesEqual(subkeyPayload, KAT_HKDF_EXPECTED_SUBKEY_PAYLOAD, FL_AES256_KEY_LEN),
               "'payload' subkey matches known-answer vector");
    TEST_CHECK(!TestSupport_BytesEqual(subkeyVerify, subkeyPayload, FL_AES256_KEY_LEN),
               "different info strings produce different subkeys (domain separation holds)");
}

static void Test_Rng_BasicSanity(void)
{
    printf("Rng_BasicSanity:\n");

    unsigned char buf1[32], buf2[32];
    CryptoStatus s1 = Crypto_RandomBytes(buf1, sizeof(buf1));
    CryptoStatus s2 = Crypto_RandomBytes(buf2, sizeof(buf2));

    TEST_CHECK(s1 == CRYPTO_OK && s2 == CRYPTO_OK, "Crypto_RandomBytes returns CRYPTO_OK");
    /* This cannot prove randomness -- it can only catch a broken
     * implementation that returns all-zeros or a fixed pattern, which
     * is exactly the class of bug most worth catching automatically. */
    TEST_CHECK(!TestSupport_BytesEqual(buf1, buf2, sizeof(buf1)),
               "two consecutive calls produce different output");
    TEST_CHECK(!TestSupport_IsAllZero(buf1, sizeof(buf1)) && !TestSupport_IsAllZero(buf2, sizeof(buf2)),
               "output is not all-zero");
}

static void Test_SecureMem_Zero(void)
{
    printf("SecureMem_Zero:\n");

    unsigned char buf[64];
    memset(buf, 0xAA, sizeof(buf));
    SecureMem_Zero(buf, sizeof(buf));

    TEST_CHECK(TestSupport_IsAllZero(buf, sizeof(buf)), "buffer is fully zeroed after SecureMem_Zero");
}

void RunCryptoTests(int* outRun, int* outPassed)
{
    printf("--- Crypto module tests ---\n");

    g_testsRun = 0;
    g_testsPassed = 0;

    Test_AesGcm_KnownAnswer();
    Test_AesGcm_TamperDetection();
    Test_AesGcm_EmptyPlaintext();
    Test_Pbkdf2_KnownAnswer();
    Test_Hkdf_DomainSeparation();
    Test_Rng_BasicSanity();
    Test_SecureMem_Zero();

    *outRun = g_testsRun;
    *outPassed = g_testsPassed;
}
