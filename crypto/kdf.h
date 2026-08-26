/*
 * kdf.h
 *
 * Password-based key derivation (PBKDF2-HMAC-SHA256) and purpose-
 * specific subkey derivation (HKDF-SHA256, expand-only). See
 * Security.md for the reasoning behind key separation.
 */

#ifndef FOLDERLOCKER_CRYPTO_KDF_H
#define FOLDERLOCKER_CRYPTO_KDF_H

#include <stddef.h>
#include "crypto_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Derives a 32-byte master key from a password using PBKDF2-HMAC-SHA256.
 *
 * This master key must never be used directly for encryption -- always
 * pass it through Kdf_DeriveSubkey() first with a purpose-specific info
 * string. That keeps password verification, TOC encryption, and payload
 * encryption cryptographically independent of one another.
 *
 * `iterations` should come from the container's stored format (so it
 * can be increased for new containers later without breaking old ones),
 * never hardcoded at a call site. A benchmarking helper to choose a
 * good default for newly created containers is planned for a later
 * module; for now, callers (including our tests) must supply it
 * explicitly.
 *
 * Password length/strength policy (minimum length, complexity, etc.)
 * is deliberately NOT enforced here -- that belongs to the password
 * module (a later module), not the crypto layer. This function only
 * rejects the degenerate case of a NULL or zero-length password.
 */
CryptoStatus Kdf_DeriveMasterKey(
    const char* password, size_t passwordLen,
    const unsigned char salt[FL_PBKDF2_SALT_LEN],
    unsigned int iterations,
    unsigned char masterKeyOut[FL_MASTER_KEY_LEN]);

/*
 * Derives a purpose-specific 32-byte subkey from the master key using
 * HKDF-SHA256 in expand-only mode (RFC 5869). `info` should be a short,
 * unique, purpose-specific ASCII string (e.g. "FolderLocker-v1-verify",
 * "FolderLocker-v1-payload") -- different info strings applied to the
 * same master key produce independent, unrelated subkeys.
 *
 * We deliberately use expand-only mode (skipping HKDF-Extract): PBKDF2's
 * output is already a uniformly distributed 256-bit value, which is
 * exactly what Extract exists to produce from a *non-uniform* input
 * (like a raw Diffie-Hellman shared secret). Running Extract again on
 * an already-uniform key adds a redundant hash step without adding
 * security margin. Running full Extract-then-Expand anyway, as extra
 * defense in depth against mistakes elsewhere, is also a defensible
 * choice -- we're recording here that we considered it and picked the
 * simpler option deliberately, not by default.
 */
CryptoStatus Kdf_DeriveSubkey(
    const unsigned char masterKey[FL_MASTER_KEY_LEN],
    const char* info,
    unsigned char subkeyOut[FL_AES256_KEY_LEN]);

#ifdef __cplusplus
}
#endif

#endif /* FOLDERLOCKER_CRYPTO_KDF_H */
