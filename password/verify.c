/*
 * verify.c
 *
 * See verify.h for the contract and reasoning.
 */

#include "verify.h"
#include "policy.h"
#include <string.h>
#include <openssl/crypto.h>
#include "../crypto/kdf.h"
#include "../crypto/rng.h"
#include "../crypto/secure_mem.h"
#include "../logging/logger.h"

/* Must match the info string used in crypto module's own known-answer
 * tests (test_crypto.c) and documented in Security.md's info-string
 * convention -- "FolderLocker-v1-<purpose>". */
#define FL_HKDF_INFO_VERIFY "FolderLocker-v1-verify"

/*
 * Derives the "verify" subkey for a candidate password against a given
 * salt/iterations, without ever returning the master key to the
 * caller -- it's zeroed here before this function returns either way.
 */
static PasswordStatus DeriveVerifyTag(
    const char* password, size_t passwordLen,
    const unsigned char salt[FL_PBKDF2_SALT_LEN],
    unsigned int iterations,
    unsigned char verifyTagOut[FL_AES256_KEY_LEN])
{
    unsigned char masterKey[FL_MASTER_KEY_LEN];

    CryptoStatus kdfStatus = Kdf_DeriveMasterKey(password, passwordLen, salt, iterations, masterKey);
    if (kdfStatus != CRYPTO_OK) {
        LOG_ERROR("DeriveVerifyTag: Kdf_DeriveMasterKey failed");
        return PASSWORD_ERR_CRYPTO;
    }

    CryptoStatus hkdfStatus = Kdf_DeriveSubkey(masterKey, FL_HKDF_INFO_VERIFY, verifyTagOut);
    SecureMem_Zero(masterKey, sizeof(masterKey)); /* the master key never leaves this function */

    if (hkdfStatus != CRYPTO_OK) {
        LOG_ERROR("DeriveVerifyTag: Kdf_DeriveSubkey failed");
        return PASSWORD_ERR_CRYPTO;
    }

    return PASSWORD_OK;
}

PasswordStatus PasswordVerifier_Create(
    const char* password, size_t passwordLen,
    PasswordVerifier* verifierOut)
{
    return PasswordVerifier_CreateWithIterations(password, passwordLen, FL_PBKDF2_DEFAULT_ITERATIONS, verifierOut);
}

PasswordStatus PasswordVerifier_CreateWithIterations(
    const char* password, size_t passwordLen, unsigned int iterations,
    PasswordVerifier* verifierOut)
{
    if (password == NULL || passwordLen == 0 || verifierOut == NULL || iterations == 0) {
        return PASSWORD_ERR_INVALID_ARG;
    }

    PasswordStatus policyStatus = Password_CheckPolicy(password, passwordLen);
    if (policyStatus != PASSWORD_OK) {
        return policyStatus;
    }

    CryptoStatus rngStatus = Crypto_RandomBytes(verifierOut->salt, FL_PBKDF2_SALT_LEN);
    if (rngStatus != CRYPTO_OK) {
        LOG_ERROR("PasswordVerifier_Create: salt generation failed");
        return PASSWORD_ERR_CRYPTO;
    }

    verifierOut->iterations = iterations;

    return DeriveVerifyTag(password, passwordLen, verifierOut->salt,
                            verifierOut->iterations, verifierOut->verifyTag);
}

PasswordStatus PasswordVerifier_Check(
    const PasswordVerifier* verifier,
    const char* password, size_t passwordLen)
{
    if (verifier == NULL || password == NULL || passwordLen == 0) {
        return PASSWORD_ERR_INVALID_ARG;
    }

    unsigned char candidateTag[FL_AES256_KEY_LEN];
    PasswordStatus status = DeriveVerifyTag(password, passwordLen, verifier->salt,
                                             verifier->iterations, candidateTag);
    if (status != PASSWORD_OK) {
        return status;
    }

    int cmp = CRYPTO_memcmp(candidateTag, verifier->verifyTag, FL_AES256_KEY_LEN);
    SecureMem_Zero(candidateTag, sizeof(candidateTag));

    return (cmp == 0) ? PASSWORD_OK : PASSWORD_ERR_MISMATCH;
}

PasswordStatus PasswordVerifier_ChangePassword(
    const PasswordVerifier* oldVerifier,
    const char* oldPassword, size_t oldPasswordLen,
    const char* newPassword, size_t newPasswordLen,
    PasswordVerifier* newVerifierOut)
{
    if (oldVerifier == NULL || oldPassword == NULL || newPassword == NULL || newVerifierOut == NULL) {
        return PASSWORD_ERR_INVALID_ARG;
    }

    PasswordStatus checkStatus = PasswordVerifier_Check(oldVerifier, oldPassword, oldPasswordLen);
    if (checkStatus != PASSWORD_OK) {
        /* Wrong old password (PASSWORD_ERR_MISMATCH) or an underlying
         * crypto failure (PASSWORD_ERR_CRYPTO) -- either way, do not
         * touch newVerifierOut. */
        return checkStatus;
    }

    return PasswordVerifier_Create(newPassword, newPasswordLen, newVerifierOut);
}
