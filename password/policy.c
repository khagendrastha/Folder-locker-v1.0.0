/*
 * policy.c
 *
 * See policy.h for the contract and reasoning.
 */

#include "policy.h"
#include <string.h>
#include <ctype.h>
#include <stdbool.h>

/* A short list of catastrophically common passwords, checked
 * case-insensitively. See policy.h for why this list is intentionally
 * small and not a substitute for a real breach-corpus check. */
static const char* const COMMON_PASSWORDS[] = {
    "password", "123456", "12345678", "123456789", "qwerty",
    "letmein", "admin", "welcome", "monkey", "dragon",
    "111111", "abc123", "iloveyou", "password1", "1234567890",
    "qwertyuiop", "sunshine", "princess", "football", "trustno1"
};
#define COMMON_PASSWORDS_COUNT (sizeof(COMMON_PASSWORDS) / sizeof(COMMON_PASSWORDS[0]))

static bool EqualsCaseInsensitive(const char* a, const char* b)
{
    while (*a != '\0' && *b != '\0') {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) {
            return false;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

PasswordStatus Password_CheckPolicy(const char* password, size_t passwordLen)
{
    if (password == NULL) {
        return PASSWORD_ERR_INVALID_ARG;
    }

    if (passwordLen < FL_PASSWORD_MIN_LEN) {
        return PASSWORD_ERR_TOO_WEAK;
    }

    for (size_t i = 0; i < COMMON_PASSWORDS_COUNT; i++) {
        if (EqualsCaseInsensitive(password, COMMON_PASSWORDS[i])) {
            return PASSWORD_ERR_TOO_WEAK;
        }
    }

    return PASSWORD_OK;
}
