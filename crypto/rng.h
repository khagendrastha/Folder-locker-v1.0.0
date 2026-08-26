/*
 * rng.h
 *
 * Cryptographically secure random byte generation. This is the ONLY
 * approved source of randomness for anything security-relevant in this
 * codebase -- GCM nonces, PBKDF2 salts, and anything added later.
 * rand()/srand() must never appear in this project.
 */

#ifndef FOLDERLOCKER_CRYPTO_RNG_H
#define FOLDERLOCKER_CRYPTO_RNG_H

#include <stddef.h>
#include "crypto_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Fills `buffer` with `length` cryptographically secure random bytes,
 * via OpenSSL's RAND_bytes (backed by BCryptGenRandom on Windows). No
 * manual seeding is required -- OpenSSL 3.x seeds itself from the OS
 * CSPRNG automatically on first use.
 *
 * Returns CRYPTO_ERR_OPENSSL if the underlying CSPRNG is unavailable or
 * fails. There is no safe fallback for that case -- callers must treat
 * it as fatal for whatever operation needed the randomness, never
 * substitute a weaker source.
 */
CryptoStatus Crypto_RandomBytes(unsigned char* buffer, size_t length);

#ifdef __cplusplus
}
#endif

#endif /* FOLDERLOCKER_CRYPTO_RNG_H */
