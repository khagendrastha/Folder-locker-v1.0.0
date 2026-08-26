/*
 * password_types.h
 *
 * Shared constants and the status enum for the password module,
 * mirroring the pattern crypto_types.h established for the crypto
 * module.
 */

#ifndef FOLDERLOCKER_PASSWORD_TYPES_H
#define FOLDERLOCKER_PASSWORD_TYPES_H

#ifdef __cplusplus
extern "C" {
#endif

typedef enum PasswordStatus {
    PASSWORD_OK = 0,
    PASSWORD_ERR_INVALID_ARG,       /* caller passed a bad argument */
    PASSWORD_ERR_IO,                /* console read/write failed */
    PASSWORD_ERR_BUFFER_TOO_SMALL,  /* typed input didn't fit the caller's buffer */
    PASSWORD_ERR_TOO_WEAK,          /* fails minimum policy (see policy.h) */
    PASSWORD_ERR_MISMATCH,          /* confirmation didn't match, or a verifier check failed */
    PASSWORD_ERR_CRYPTO             /* an underlying crypto-module call failed; see logs */
} PasswordStatus;

/* Generous ceiling on password length. Also sizes every fixed-size
 * stack buffer this module uses for password entry -- callers should
 * size their own buffers to FL_PASSWORD_MAX_LEN + 1 (for the null
 * terminator) rather than something smaller or dynamically sized. */
#define FL_PASSWORD_MAX_LEN 256u

/* Minimum accepted password length. Current guidance (NIST SP 800-63B)
 * favors length over composition rules -- see policy.h. */
#define FL_PASSWORD_MIN_LEN 8u

#ifdef __cplusplus
}
#endif

#endif /* FOLDERLOCKER_PASSWORD_TYPES_H */
