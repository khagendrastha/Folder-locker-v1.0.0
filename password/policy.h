/*
 * policy.h
 *
 * Minimum password strength policy, kept separate from both password
 * entry (prompt.h) and key derivation (crypto/kdf.h) so each concern
 * can be reasoned about -- and tested -- on its own.
 */

#ifndef FOLDERLOCKER_PASSWORD_POLICY_H
#define FOLDERLOCKER_PASSWORD_POLICY_H

#include <stddef.h>
#include "password_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Checks a candidate password against this project's minimum policy:
 * at least FL_PASSWORD_MIN_LEN characters, and not one of a short list
 * of catastrophically common passwords (checked case-insensitively).
 *
 * Deliberately does NOT enforce composition rules (forced uppercase /
 * digit / symbol). Current guidance (NIST SP 800-63B) favors length
 * over composition -- composition rules are well documented to push
 * people toward predictable patterns ("Password1!") rather than
 * actually stronger passwords.
 *
 * The common-password list here is small and hardcoded -- it catches
 * the most egregious cases for free, with no network dependency. It is
 * NOT a substitute for a real compromised-password check (e.g. against
 * a breach-corpus list); that would be a reasonable future improvement,
 * not a requirement for this module.
 *
 * Returns PASSWORD_OK if the password passes, PASSWORD_ERR_TOO_WEAK if
 * it doesn't, PASSWORD_ERR_INVALID_ARG if password is NULL.
 */
PasswordStatus Password_CheckPolicy(const char* password, size_t passwordLen);

#ifdef __cplusplus
}
#endif

#endif /* FOLDERLOCKER_PASSWORD_POLICY_H */
