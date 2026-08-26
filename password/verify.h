/*
 * verify.h
 *
 * Ties a password to a verifiable, storable record without ever
 * storing the password itself or the master key it derives to. See
 * Security.md for the key-separation reasoning this builds on.
 */

#ifndef FOLDERLOCKER_PASSWORD_VERIFY_H
#define FOLDERLOCKER_PASSWORD_VERIFY_H

#include <stddef.h>
#include "password_types.h"
#include "../crypto/crypto_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Default PBKDF2 iteration count for new containers; defined in
 * crypto/crypto_types.h with the measured justification.  See
 * docs/Security.md ("Iteration policy").
 */

/*
 * Everything needed to verify a password later, without storing the
 * password or the master key it derives to. This is what a container
 * header will eventually persist (module 5+) -- this module only
 * builds and checks the in-memory value.
 */
typedef struct PasswordVerifier {
    unsigned char salt[FL_PBKDF2_SALT_LEN];
    unsigned int  iterations;
    unsigned char verifyTag[FL_AES256_KEY_LEN];
} PasswordVerifier;

/*
 * Creates a new PasswordVerifier for `password`: checks it against
 * Password_CheckPolicy() first, then generates a fresh random salt,
 * uses FL_PBKDF2_DEFAULT_ITERATIONS, and derives the "verify"
 * subkey to store.
 *
 * Deliberately does NOT derive or return the master key or any
 * payload/TOC subkeys -- callers needing those call
 * Kdf_DeriveMasterKey/Kdf_DeriveSubkey themselves with the same
 * password+salt+iterations. Keeping verifier creation and key
 * derivation as separate calls means the container module can derive
 * exactly the subkeys it needs, when it needs them, without this
 * module needing to know anything about the container format.
 *
 * Returns PASSWORD_ERR_TOO_WEAK if the password fails policy (in which
 * case verifierOut is left untouched), PASSWORD_ERR_CRYPTO if an
 * underlying crypto call fails unexpectedly, PASSWORD_OK on success.
 */
PasswordStatus PasswordVerifier_Create(
    const char* password, size_t passwordLen,
    PasswordVerifier* verifierOut);

PasswordStatus PasswordVerifier_CreateWithIterations(
    const char* password, size_t passwordLen, unsigned int iterations,
    PasswordVerifier* verifierOut);

/*
 * Checks whether `password` matches the password used to create
 * `verifier`, using the salt and iteration count already stored in
 * `verifier` -- this is not where a different iteration count gets
 * plugged in; that comes from the container header once one exists.
 *
 * Comparison uses OpenSSL's CRYPTO_memcmp (constant-time), not memcmp
 * -- comparing derived key material with a short-circuiting comparison
 * is a textbook timing side channel. Constant-time comparison costs
 * nothing extra and removes the question entirely.
 *
 * Returns PASSWORD_OK if the password is correct, PASSWORD_ERR_MISMATCH
 * if it is not, PASSWORD_ERR_CRYPTO if an underlying crypto call
 * itself failed unexpectedly (distinct from "wrong password").
 */
PasswordStatus PasswordVerifier_Check(
    const PasswordVerifier* verifier,
    const char* password, size_t passwordLen);

/*
 * Password change: verifies `oldPassword` against `oldVerifier`, and
 * only if that succeeds, builds a brand-new PasswordVerifier for
 * `newPassword` (fresh salt, fresh derivation) via
 * PasswordVerifier_Create.
 *
 * Does NOT re-encrypt anything -- that's the container module's job,
 * once it exists: on PASSWORD_OK here, it must re-wrap its TOC/payload
 * subkeys under the new master key (derivable from newPassword +
 * newVerifierOut->salt/iterations) before discarding the old ones.
 * This function's only responsibility is the password-side check and
 * the new verifier record.
 *
 * On PASSWORD_ERR_MISMATCH (wrong old password), newVerifierOut is
 * left untouched.
 */
PasswordStatus PasswordVerifier_ChangePassword(
    const PasswordVerifier* oldVerifier,
    const char* oldPassword, size_t oldPasswordLen,
    const char* newPassword, size_t newPasswordLen,
    PasswordVerifier* newVerifierOut);

#ifdef __cplusplus
}
#endif

#endif /* FOLDERLOCKER_PASSWORD_VERIFY_H */
