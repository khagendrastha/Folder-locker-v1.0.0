#include "chunked_payload.h"
#include <stdlib.h>
#include <string.h>
#include "../crypto/aes_gcm.h"
#include "../crypto/rng.h"

ContainerStatus ChunkedPayload_Encrypt(const unsigned char key[FL_AES256_KEY_LEN], uint64_t index, uint64_t total, const unsigned char* plain, size_t len, unsigned char** out, size_t* outLen)
{
    if (!key || (!plain && len) || !out || !outLen || total == 0 || index >= total || index > UINT32_MAX || total > UINT32_MAX) return CONTAINER_ERR_INVALID_ARG;
    if (len > SIZE_MAX - FL_GCM_NONCE_LEN - FL_GCM_TAG_LEN) return CONTAINER_ERR_LIMIT;
    unsigned char* record = (unsigned char*)malloc(FL_GCM_NONCE_LEN + len + FL_GCM_TAG_LEN); if (!record) return CONTAINER_ERR_OUT_OF_MEMORY;
    unsigned char aad[8];
    aad[0] = (unsigned char)index; aad[1] = (unsigned char)(index >> 8); aad[2] = (unsigned char)(index >> 16); aad[3] = (unsigned char)(index >> 24);
    aad[4] = (unsigned char)total; aad[5] = (unsigned char)(total >> 8); aad[6] = (unsigned char)(total >> 16); aad[7] = (unsigned char)(total >> 24);
    CryptoStatus s = Crypto_RandomBytes(record, FL_GCM_NONCE_LEN);
    if (s == CRYPTO_OK) s = AesGcm_Encrypt(key, record, aad, sizeof(aad), plain, len, record + FL_GCM_NONCE_LEN, record + FL_GCM_NONCE_LEN + len);
    if (s != CRYPTO_OK) { free(record); return CONTAINER_ERR_CRYPTO; }
    *out = record; *outLen = FL_GCM_NONCE_LEN + len + FL_GCM_TAG_LEN; return CONTAINER_OK;
}

ContainerStatus ChunkedPayload_Decrypt(const unsigned char key[FL_AES256_KEY_LEN], uint64_t index, uint64_t total, const unsigned char* record, size_t recordLen, unsigned char* plain, size_t len)
{
    if (!key || !record || (!plain && len) || total == 0 || index >= total || index > UINT32_MAX || total > UINT32_MAX || recordLen != FL_GCM_NONCE_LEN + len + FL_GCM_TAG_LEN) return CONTAINER_ERR_INVALID_ARG;
    unsigned char aad[8];
    aad[0] = (unsigned char)index; aad[1] = (unsigned char)(index >> 8); aad[2] = (unsigned char)(index >> 16); aad[3] = (unsigned char)(index >> 24);
    aad[4] = (unsigned char)total; aad[5] = (unsigned char)(total >> 8); aad[6] = (unsigned char)(total >> 16); aad[7] = (unsigned char)(total >> 24);
    CryptoStatus s = AesGcm_Decrypt(key, record, aad, sizeof(aad), record + FL_GCM_NONCE_LEN, len, record + FL_GCM_NONCE_LEN + len, plain);
    if (s == CRYPTO_OK) return CONTAINER_OK;
    return s == CRYPTO_ERR_AUTH_FAILED ? CONTAINER_ERR_AUTH_FAILED : CONTAINER_ERR_CRYPTO;
}
