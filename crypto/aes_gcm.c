/*
 * aes_gcm.c
 *
 * See aes_gcm.h for the full security contract. Implementation follows
 * the standard OpenSSL EVP AEAD sequence: Init (cipher only) -> set IV
 * length -> Init (key+nonce) -> feed AAD -> feed plaintext/ciphertext ->
 * Final -> get/set tag.
 */

#include "aes_gcm.h"
#include <openssl/evp.h>
#include "secure_mem.h"
#include "../logging/logger.h"

CryptoStatus AesGcm_Encrypt(
    const unsigned char key[FL_AES256_KEY_LEN],
    const unsigned char nonce[FL_GCM_NONCE_LEN],
    const unsigned char* aad, size_t aadLen,
    const unsigned char* plaintext, size_t plaintextLen,
    unsigned char* ciphertextOut,
    unsigned char tagOut[FL_GCM_TAG_LEN])
{
    if (key == NULL || nonce == NULL || tagOut == NULL) {
        return CRYPTO_ERR_INVALID_ARG;
    }
    if (plaintextLen > 0 && (plaintext == NULL || ciphertextOut == NULL)) {
        return CRYPTO_ERR_INVALID_ARG;
    }
    if (aadLen > 0 && aad == NULL) {
        return CRYPTO_ERR_INVALID_ARG;
    }

    CryptoStatus status = CRYPTO_ERR_OPENSSL;
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        LOG_ERROR("AesGcm_Encrypt: EVP_CIPHER_CTX_new failed");
        return CRYPTO_ERR_OPENSSL;
    }

    int outLen = 0;
    int totalLen = 0;

    /* Select the cipher first, with no key/nonce yet -- the nonce
     * length must be set before the key+nonce are supplied. */
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) {
        goto cleanup;
    }

    /* Set the nonce length explicitly. This happens to already be
     * OpenSSL's default for GCM, but setting it explicitly means this
     * code stays correct even if FL_GCM_NONCE_LEN is ever changed,
     * rather than silently relying on a default matching our constant. */
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, FL_GCM_NONCE_LEN, NULL) != 1) {
        goto cleanup;
    }

    /* Now supply the actual key and nonce. */
    if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce) != 1) {
        goto cleanup;
    }

    /* AAD must be fed in before any plaintext. */
    if (aadLen > 0) {
        if (EVP_EncryptUpdate(ctx, NULL, &outLen, aad, (int)aadLen) != 1) {
            goto cleanup;
        }
    }

    /* Encrypt the plaintext. Skipped entirely for the empty-file case
     * (plaintextLen == 0) rather than calling EVP_EncryptUpdate with a
     * zero-length buffer -- that call is technically permitted but has
     * nothing useful to do, and skipping it avoids depending on
     * implementation-defined behavior for a degenerate input. */
    if (plaintextLen > 0) {
        if (EVP_EncryptUpdate(ctx, ciphertextOut, &outLen, plaintext, (int)plaintextLen) != 1) {
            goto cleanup;
        }
        totalLen += outLen;
    }

    /* Finalize. GCM is a stream-cipher mode, so this produces no
     * additional ciphertext bytes (outLen will be 0) -- but the call is
     * still required, because it's what computes the authentication
     * tag internally. */
    if (EVP_EncryptFinal_ex(ctx, ciphertextOut + totalLen, &outLen) != 1) {
        goto cleanup;
    }
    totalLen += outLen;

    /* Extract the computed tag. */
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, FL_GCM_TAG_LEN, tagOut) != 1) {
        goto cleanup;
    }

    status = CRYPTO_OK;

cleanup:
    if (status != CRYPTO_OK) {
        LOG_ERROR("AesGcm_Encrypt: OpenSSL operation failed");
    }
    EVP_CIPHER_CTX_free(ctx);
    return status;
}

CryptoStatus AesGcm_Decrypt(
    const unsigned char key[FL_AES256_KEY_LEN],
    const unsigned char nonce[FL_GCM_NONCE_LEN],
    const unsigned char* aad, size_t aadLen,
    const unsigned char* ciphertext, size_t ciphertextLen,
    const unsigned char tag[FL_GCM_TAG_LEN],
    unsigned char* plaintextOut)
{
    if (key == NULL || nonce == NULL || tag == NULL) {
        return CRYPTO_ERR_INVALID_ARG;
    }
    if (ciphertextLen > 0 && (ciphertext == NULL || plaintextOut == NULL)) {
        return CRYPTO_ERR_INVALID_ARG;
    }
    if (aadLen > 0 && aad == NULL) {
        return CRYPTO_ERR_INVALID_ARG;
    }

    CryptoStatus status = CRYPTO_ERR_OPENSSL;
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        LOG_ERROR("AesGcm_Decrypt: EVP_CIPHER_CTX_new failed");
        return CRYPTO_ERR_OPENSSL;
    }

    int outLen = 0;
    int totalLen = 0;

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) {
        goto cleanup;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, FL_GCM_NONCE_LEN, NULL) != 1) {
        goto cleanup;
    }
    if (EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce) != 1) {
        goto cleanup;
    }
    if (aadLen > 0) {
        if (EVP_DecryptUpdate(ctx, NULL, &outLen, aad, (int)aadLen) != 1) {
            goto cleanup;
        }
    }

    /* SECURITY NOTE: this call writes plaintext bytes into plaintextOut
     * as it processes the ciphertext -- BEFORE the authentication tag
     * has been checked. Verification only happens in
     * EVP_DecryptFinal_ex() below. If that final check fails, the
     * bytes written here are unauthenticated and potentially
     * attacker-influenced; we zero them explicitly further down rather
     * than trusting every future caller to never peek at plaintextOut
     * after a non-CRYPTO_OK return. */
    if (ciphertextLen > 0) {
        if (EVP_DecryptUpdate(ctx, plaintextOut, &outLen, ciphertext, (int)ciphertextLen) != 1) {
            goto cleanup;
        }
        totalLen += outLen;
    }

    /* Tell OpenSSL which tag to check against before finalizing. */
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, FL_GCM_TAG_LEN, (void*)tag) != 1) {
        goto cleanup;
    }

    /* This is the actual authentication check. A return of <= 0 here
     * specifically means the tag did not match -- distinct in meaning
     * from every other OpenSSL failure above, so we give it its own
     * status code rather than folding it into CRYPTO_ERR_OPENSSL. This
     * lets a caller distinguish "wrong password / corrupted data" (an
     * expected, handleable outcome) from "something is broken" (a bug
     * or environment problem). */
    if (EVP_DecryptFinal_ex(ctx, plaintextOut + totalLen, &outLen) != 1) {
        if (ciphertextLen > 0) {
            SecureMem_Zero(plaintextOut, ciphertextLen);
        }
        LOG_WARN("AesGcm_Decrypt: authentication failed (wrong key, or corrupted/tampered data)");
        status = CRYPTO_ERR_AUTH_FAILED;
        goto cleanup;
    }
    totalLen += outLen;

    status = CRYPTO_OK;

cleanup:
    if (status == CRYPTO_ERR_OPENSSL) {
        LOG_ERROR("AesGcm_Decrypt: OpenSSL operation failed");
    }
    EVP_CIPHER_CTX_free(ctx);
    return status;
}
