/*
 * aes_gcm.h
 *
 * AES-256-GCM authenticated encryption, via OpenSSL's EVP API. No
 * cryptographic primitives are implemented here -- this is a thin,
 * carefully-documented wrapper over libcrypto.
 */

#ifndef FOLDERLOCKER_CRYPTO_AES_GCM_H
#define FOLDERLOCKER_CRYPTO_AES_GCM_H

#include <stddef.h>
#include "crypto_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Encrypts `plaintextLen` bytes with AES-256-GCM.
 *
 * key           : FL_AES256_KEY_LEN bytes.
 * nonce         : FL_GCM_NONCE_LEN bytes. MUST be unique for every
 *                 encryption performed under the same key -- reusing a
 *                 nonce with the same key breaks both confidentiality
 *                 and authenticity for every message that shares it.
 *                 Always generate it fresh with Crypto_RandomBytes()
 *                 immediately before the call; never reuse, derive, or
 *                 hardcode one.
 * aad           : optional additional authenticated data (may be NULL
 *                 if aadLen is 0). Authenticated but not encrypted --
 *                 used to bind context (e.g. a chunk index, in the
 *                 container module) into the tag without needing to
 *                 encrypt that context.
 * plaintext     : data to encrypt. May be NULL only if plaintextLen is 0
 *                 (the empty-file case).
 * ciphertextOut : buffer of at least plaintextLen bytes. May be NULL
 *                 only if plaintextLen is 0.
 * tagOut        : buffer of exactly FL_GCM_TAG_LEN bytes; receives the
 *                 authentication tag. Store this alongside the
 *                 ciphertext -- it is required to decrypt.
 *
 * Returns CRYPTO_OK on success. On any failure, ciphertextOut's
 * contents are undefined and must not be used.
 */
CryptoStatus AesGcm_Encrypt(
    const unsigned char key[FL_AES256_KEY_LEN],
    const unsigned char nonce[FL_GCM_NONCE_LEN],
    const unsigned char* aad, size_t aadLen,
    const unsigned char* plaintext, size_t plaintextLen,
    unsigned char* ciphertextOut,
    unsigned char tagOut[FL_GCM_TAG_LEN]);

/*
 * Decrypts and verifies `ciphertextLen` bytes with AES-256-GCM. Same
 * parameter conventions as AesGcm_Encrypt, plus `tag`: the
 * FL_GCM_TAG_LEN-byte tag produced by the matching encrypt call.
 *
 * Returns CRYPTO_OK if and only if the tag verifies AND the aad matches
 * what was used at encryption time -- in that case plaintextOut holds
 * the recovered plaintext and it is safe to use.
 *
 * Returns CRYPTO_ERR_AUTH_FAILED if the tag does not verify: the key is
 * wrong (e.g. wrong password), or the ciphertext, tag, or aad were
 * corrupted or tampered with. On this return value, plaintextOut is
 * explicitly zeroed by this function before returning, because OpenSSL
 * writes plaintext bytes into it during decryption BEFORE the tag has
 * been checked (verification only happens at the very end) -- so
 * without this, a caller that ignored the return value could observe
 * unauthenticated, potentially attacker-influenced plaintext. Callers
 * must still never use plaintextOut except on a CRYPTO_OK return; this
 * zeroing is defense in depth, not permission to skip checking the
 * return value.
 */
CryptoStatus AesGcm_Decrypt(
    const unsigned char key[FL_AES256_KEY_LEN],
    const unsigned char nonce[FL_GCM_NONCE_LEN],
    const unsigned char* aad, size_t aadLen,
    const unsigned char* ciphertext, size_t ciphertextLen,
    const unsigned char tag[FL_GCM_TAG_LEN],
    unsigned char* plaintextOut);

#ifdef __cplusplus
}
#endif

#endif /* FOLDERLOCKER_CRYPTO_AES_GCM_H */
