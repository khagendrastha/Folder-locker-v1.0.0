/*
 * test_password.c
 *
 * Tests for the password module. Unlike test_crypto.c, these are
 * BEHAVIORAL tests, not known-answer (byte-exact) tests -- and that's
 * deliberate, not a gap in rigor: PasswordVerifier is built directly on
 * Kdf_DeriveMasterKey/Kdf_DeriveSubkey, which already have byte-exact
 * KAT coverage in test_crypto.c. Re-deriving exact expected bytes here
 * would just be re-testing the crypto module through an extra layer of
 * indirection. What's actually new and worth testing at this layer is
 * the module's *behavior*: does the right password get accepted, does
 * the wrong one get rejected, does a fresh salt get generated each
 * time, does password-change correctly gate on the old password.
 */

#include <stdio.h>
#include <string.h>
#include <stdbool.h>
#include "../password/password_types.h"
#include "../password/policy.h"
#include "../password/verify.h"
#include "test_support.h"
#include "test_runner.h"

static int g_testsRun = 0;
static int g_testsPassed = 0;

static void Test_CheckPolicy_Length(void)
{
    printf("CheckPolicy_Length:\n");

    TEST_CHECK(Password_CheckPolicy("short1", 6) == PASSWORD_ERR_TOO_WEAK,
               "password shorter than minimum is rejected");

    /* Boundary: exactly FL_PASSWORD_MIN_LEN characters, and none of
     * them spell a common password, should pass. */
    const char* eightChars = "xQ7mK2pw";
    TEST_CHECK(strlen(eightChars) == FL_PASSWORD_MIN_LEN, "test fixture is exactly the boundary length");
    TEST_CHECK(Password_CheckPolicy(eightChars, strlen(eightChars)) == PASSWORD_OK,
               "password at exactly the minimum length is accepted");

    TEST_CHECK(Password_CheckPolicy(NULL, 0) == PASSWORD_ERR_INVALID_ARG,
               "NULL password is rejected as an invalid argument");
}

static void Test_CheckPolicy_CommonPasswordList(void)
{
    printf("CheckPolicy_CommonPasswordList:\n");

    TEST_CHECK(Password_CheckPolicy("password1", 9) == PASSWORD_ERR_TOO_WEAK,
               "a known common password is rejected");
    TEST_CHECK(Password_CheckPolicy("PaSsWoRd1", 9) == PASSWORD_ERR_TOO_WEAK,
               "common-password check is case-insensitive");
    TEST_CHECK(Password_CheckPolicy("correct-horse-battery-staple-42", 32) == PASSWORD_OK,
               "a long, uncommon passphrase is accepted");
}

static void Test_Verifier_CreateAndCheck(void)
{
    printf("Verifier_CreateAndCheck:\n");

    const char* correctPassword = "correct-horse-battery-staple";
    const char* wrongPassword = "correct-horse-battery-staplf"; /* one char different */

    PasswordVerifier verifier;
    PasswordStatus createStatus = PasswordVerifier_Create(
        correctPassword, strlen(correctPassword), &verifier);
    TEST_CHECK(createStatus == PASSWORD_OK, "creating a verifier for a valid password succeeds");

    PasswordStatus checkCorrect = PasswordVerifier_Check(
        &verifier, correctPassword, strlen(correctPassword));
    TEST_CHECK(checkCorrect == PASSWORD_OK, "checking the correct password against its own verifier succeeds");

    PasswordStatus checkWrong = PasswordVerifier_Check(
        &verifier, wrongPassword, strlen(wrongPassword));
    TEST_CHECK(checkWrong == PASSWORD_ERR_MISMATCH, "checking a wrong (but similar) password is rejected");

    PasswordStatus checkEmpty = PasswordVerifier_Check(&verifier, "", 0);
    TEST_CHECK(checkEmpty == PASSWORD_ERR_INVALID_ARG, "checking a zero-length password is rejected as invalid, not mismatched");
}

static void Test_Verifier_RejectsWeakPassword(void)
{
    printf("Verifier_RejectsWeakPassword:\n");

    PasswordVerifier verifier;
    /* Poison the struct first, so we can confirm it's genuinely left
     * untouched on a policy rejection, not partially written before
     * the rejection is detected. */
    memset(&verifier, 0xAA, sizeof(verifier));

    PasswordStatus status = PasswordVerifier_Create("weak", 4, &verifier);
    TEST_CHECK(status == PASSWORD_ERR_TOO_WEAK, "creating a verifier for a too-short password is rejected");

    unsigned char expectedPattern[sizeof(verifier)];
    memset(expectedPattern, 0xAA, sizeof(expectedPattern));
    TEST_CHECK(TestSupport_BytesEqual((unsigned char*)&verifier, expectedPattern, sizeof(expectedPattern)),
               "on policy rejection, the output verifier struct is left completely untouched");
}

static void Test_Verifier_FreshSaltEachTime(void)
{
    printf("Verifier_FreshSaltEachTime:\n");

    const char* password = "the-same-password-both-times";

    PasswordVerifier verifierA, verifierB;
    PasswordVerifier_Create(password, strlen(password), &verifierA);
    PasswordVerifier_Create(password, strlen(password), &verifierB);

    TEST_CHECK(!TestSupport_BytesEqual(verifierA.salt, verifierB.salt, FL_PBKDF2_SALT_LEN),
               "two verifiers created from the same password get different random salts");
    TEST_CHECK(!TestSupport_BytesEqual(verifierA.verifyTag, verifierB.verifyTag, FL_AES256_KEY_LEN),
               "...and therefore different verify tags, even though the password is identical");

    /* Despite having different salts/tags, both must still correctly
     * validate the same original password against themselves. */
    TEST_CHECK(PasswordVerifier_Check(&verifierA, password, strlen(password)) == PASSWORD_OK,
               "verifierA still validates the shared password correctly");
    TEST_CHECK(PasswordVerifier_Check(&verifierB, password, strlen(password)) == PASSWORD_OK,
               "verifierB still validates the shared password correctly");
}

static void Test_Verifier_ChangePassword(void)
{
    printf("Verifier_ChangePassword:\n");

    const char* oldPassword = "original-password-value";
    const char* newPassword = "brand-new-password-value";
    const char* wrongOldPassword = "not-the-original-password";

    PasswordVerifier oldVerifier;
    PasswordVerifier_Create(oldPassword, strlen(oldPassword), &oldVerifier);

    /* Case 1: correct old password -> succeeds, produces a working new verifier. */
    PasswordVerifier newVerifier;
    PasswordStatus changeStatus = PasswordVerifier_ChangePassword(
        &oldVerifier, oldPassword, strlen(oldPassword),
        newPassword, strlen(newPassword),
        &newVerifier);

    TEST_CHECK(changeStatus == PASSWORD_OK, "password change with the correct old password succeeds");
    TEST_CHECK(PasswordVerifier_Check(&newVerifier, newPassword, strlen(newPassword)) == PASSWORD_OK,
               "the new verifier validates the new password");
    TEST_CHECK(PasswordVerifier_Check(&newVerifier, oldPassword, strlen(oldPassword)) == PASSWORD_ERR_MISMATCH,
               "the new verifier rejects the old password");
    TEST_CHECK(PasswordVerifier_Check(&oldVerifier, oldPassword, strlen(oldPassword)) == PASSWORD_OK,
               "the original verifier object is untouched and still validates the old password");

    /* Case 2: wrong old password -> rejected, newVerifierOut left untouched. */
    PasswordVerifier untouchedVerifier;
    memset(&untouchedVerifier, 0xBB, sizeof(untouchedVerifier));

    PasswordStatus rejectedStatus = PasswordVerifier_ChangePassword(
        &oldVerifier, wrongOldPassword, strlen(wrongOldPassword),
        newPassword, strlen(newPassword),
        &untouchedVerifier);

    TEST_CHECK(rejectedStatus == PASSWORD_ERR_MISMATCH, "password change with the wrong old password is rejected");

    unsigned char expectedPattern[sizeof(untouchedVerifier)];
    memset(expectedPattern, 0xBB, sizeof(expectedPattern));
    TEST_CHECK(TestSupport_BytesEqual((unsigned char*)&untouchedVerifier, expectedPattern, sizeof(expectedPattern)),
               "on rejection, the output verifier struct is left completely untouched");
}

void RunPasswordTests(int* outRun, int* outPassed)
{
    printf("--- Password module tests ---\n");

    g_testsRun = 0;
    g_testsPassed = 0;

    Test_CheckPolicy_Length();
    Test_CheckPolicy_CommonPasswordList();
    Test_Verifier_CreateAndCheck();
    Test_Verifier_RejectsWeakPassword();
    Test_Verifier_FreshSaltEachTime();
    Test_Verifier_ChangePassword();

    *outRun = g_testsRun;
    *outPassed = g_testsPassed;
}
