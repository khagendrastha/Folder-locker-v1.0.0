/*
 * kdf.c
 *
 * See kdf.h for the contract and reasoning.
 */

#include "kdf.h"
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <string.h>
#include "../logging/logger.h"

CryptoStatus Kdf_DeriveMasterKey(
    const char* password, size_t passwordLen,
    const unsigned char salt[FL_PBKDF2_SALT_LEN],
    unsigned int iterations,
    unsigned char masterKeyOut[FL_MASTER_KEY_LEN])
{
    if (password == NULL || passwordLen == 0 || salt == NULL || masterKeyOut == NULL) {
        return CRYPTO_ERR_INVALID_ARG;
    }
    if (iterations == 0) {
        return CRYPTO_ERR_INVALID_ARG;
    }

    int rc = PKCS5_PBKDF2_HMAC(
        password, (int)passwordLen,
        salt, (int)FL_PBKDF2_SALT_LEN,
        (int)iterations,
        EVP_sha256(),
        (int)FL_MASTER_KEY_LEN,
        masterKeyOut);

    if (rc != 1) {
        LOG_ERROR("Kdf_DeriveMasterKey: PKCS5_PBKDF2_HMAC failed (iterations=%u)", iterations);
        return CRYPTO_ERR_OPENSSL;
    }

    return CRYPTO_OK;
}

CryptoStatus Kdf_DeriveSubkey(
    const unsigned char masterKey[FL_MASTER_KEY_LEN],
    const char* info,
    unsigned char subkeyOut[FL_AES256_KEY_LEN])
{
    if (masterKey == NULL || info == NULL || subkeyOut == NULL) {
        return CRYPTO_ERR_INVALID_ARG;
    }

    CryptoStatus status = CRYPTO_ERR_OPENSSL;
    EVP_KDF* kdf = NULL;
    EVP_KDF_CTX* kctx = NULL;
    OSSL_PARAM params[5];
    size_t idx = 0;
    int mode = EVP_KDF_HKDF_MODE_EXPAND_ONLY;

    kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    if (kdf == NULL) {
        LOG_ERROR("Kdf_DeriveSubkey: EVP_KDF_fetch(HKDF) failed -- "
                  "is the OpenSSL 'default' provider loaded?");
        return CRYPTO_ERR_OPENSSL;
    }

    kctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf); /* kctx holds its own reference; safe to free kdf now */
    if (kctx == NULL) {
        LOG_ERROR("Kdf_DeriveSubkey: EVP_KDF_CTX_new failed");
        return CRYPTO_ERR_OPENSSL;
    }

    params[idx++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA256", 0);
    params[idx++] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
    params[idx++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void*)masterKey, FL_MASTER_KEY_LEN);
    params[idx++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void*)info, strlen(info));
    params[idx] = OSSL_PARAM_construct_end();

    if (EVP_KDF_derive(kctx, subkeyOut, FL_AES256_KEY_LEN, params) <= 0) {
        LOG_ERROR("Kdf_DeriveSubkey: EVP_KDF_derive failed for info='%s'", info);
        goto cleanup;
    }

    status = CRYPTO_OK;

cleanup:
    EVP_KDF_CTX_free(kctx);
    return status;
}
