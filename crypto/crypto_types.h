/*
 * crypto_types.h
 *
 * Shared constants and the common status enum for every crypto
 * submodule. Kept in its own header so aes_gcm.h, kdf.h, and rng.h
 * don't each redeclare the same lengths and risk drifting apart.
 */

#ifndef FOLDERLOCKER_CRYPTO_TYPES_H
#define FOLDERLOCKER_CRYPTO_TYPES_H

#ifdef __cplusplus
extern "C" {
#endif

/* AES-256 key length, in bytes. */
#define FL_AES256_KEY_LEN   32

/* GCM nonce (IV) length, in bytes. 12 bytes (96 bits) is what NIST
 * SP 800-38D recommends for best performance and security; GCM
 * technically supports other lengths, but those require an extra
 * internal hashing step and buy us nothing here. */
#define FL_GCM_NONCE_LEN    12

/* GCM authentication tag length, in bytes. 16 bytes (128 bits) is the
 * standard/maximum tag size -- never shrink this to save space. */
#define FL_GCM_TAG_LEN       16

/* PBKDF2 salt length, in bytes. 16 bytes (128 bits) meets OWASP's
 * current minimum recommendation for PBKDF2 salts. */
#define FL_PBKDF2_SALT_LEN   16

/*
 * Canonical PBKDF2 iteration bounds, enforced at BOTH configuration
 * time (config.c) and container-load time (container_format.c).
 *
 * The minimum is a cracking-resistance floor: below ~10k rounds,
 * PBKDF2-HMAC-SHA256 costs effectively nothing to brute force. The
 * maximum is a denial-of-service ceiling: an attacker who can hand us
 * a container header must never be able to make US burn unbounded CPU
 * on one derivation. 100 million rounds is already minutes of work on
 * slow hardware -- far beyond anything the iteration ladder in
 * docs/Security.md would ever recommend writing -- while still being
 * finite and predictable.
 *
 * Every container FolderLocker has ever written stored a
 * config-validated value within these same bounds, so rejecting values
 * outside [MIN, MAX] at load time cannot break existing containers;
 * it only rejects values no legitimate writer could have produced.
 */
#define FL_PBKDF2_MIN_ITERATIONS     10000u
#define FL_PBKDF2_MAX_ITERATIONS     100000000u

/*
 * Default PBKDF2 iteration count for NEW containers, chosen by
 * benchmarking the production derivation path (Kdf_DeriveMasterKey)
 * on representative development hardware and selecting the ladder
 * rung whose median derivation time is closest to 500 ms.  The exact
 * value is documented in docs/Security.md ("Iteration policy") along
 * with the measurement methodology; re-running the benchmark on
 * different hardware may justify changing this compiled default.
 *
 * Existing containers always use the iteration count stored in their
 * own header and are unaffected by changes to this constant.
 *
 * 2,000,000 approx 550 ms median on Ryzen 7 5700U / 16 logical
 * processors / Windows 10.0 build 26200, Release build.  This value
 * satisfies the [FL_PBKDF2_MIN_ITERATIONS, FL_PBKDF2_MAX_ITERATIONS]
 * bounds enforced by ContainerFormat_ValidateHeader.
 */
#define FL_PBKDF2_DEFAULT_ITERATIONS 2000000u

/* Master key length, in bytes: the output of PBKDF2, and the input to
 * HKDF-expand for every purpose-specific subkey derived from it. */
#define FL_MASTER_KEY_LEN    32

typedef enum CryptoStatus {
    CRYPTO_OK = 0,
    CRYPTO_ERR_INVALID_ARG,   /* caller passed a bad argument: NULL, zero length, etc. */
    CRYPTO_ERR_OPENSSL,       /* an OpenSSL call failed unexpectedly (not an auth failure) */
    CRYPTO_ERR_AUTH_FAILED    /* GCM tag verification failed: wrong key or tampered/corrupted data */
} CryptoStatus;

#ifdef __cplusplus
}
#endif

#endif /* FOLDERLOCKER_CRYPTO_TYPES_H */
