/*
 * rng.c
 *
 * See rng.h for the security contract.
 */

#include "rng.h"
#include <openssl/rand.h>
#include "../logging/logger.h"

CryptoStatus Crypto_RandomBytes(unsigned char* buffer, size_t length)
{
    if (buffer == NULL || length == 0) {
        return CRYPTO_ERR_INVALID_ARG;
    }

    /* RAND_bytes returns exactly 1 on success. Unlike many OpenSSL
     * calls, there is no "mostly fine" return value here -- 0 or -1
     * both mean the OS-level CSPRNG is unavailable or misbehaving, and
     * we must never treat that as "good enough" and proceed with
     * whatever partial or unwritten buffer contents resulted. */
    if (RAND_bytes(buffer, (int)length) != 1) {
        LOG_ERROR("Crypto_RandomBytes: RAND_bytes failed (requested %zu bytes)", length);
        return CRYPTO_ERR_OPENSSL;
    }

    return CRYPTO_OK;
}
