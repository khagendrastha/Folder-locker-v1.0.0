/*
 * prompt.c
 *
 * See prompt.h for the full design rationale (why SetConsoleMode +
 * fgets rather than character-by-character masking).
 */

#include "prompt.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdbool.h>
#include <openssl/crypto.h>
#include "../crypto/secure_mem.h"
#include "../logging/logger.h"

PasswordStatus Password_PromptHidden(const char* promptText, char* buffer, size_t bufferSize)
{
    if (promptText == NULL || buffer == NULL || bufferSize == 0) {
        return PASSWORD_ERR_INVALID_ARG;
    }

    HANDLE hStdin = GetStdHandle(STD_INPUT_HANDLE);
    if (hStdin == INVALID_HANDLE_VALUE) {
        LOG_ERROR("Password_PromptHidden: GetStdHandle failed");
        return PASSWORD_ERR_IO;
    }

    DWORD originalMode = 0;
    if (!GetConsoleMode(hStdin, &originalMode)) {
        LOG_ERROR("Password_PromptHidden: GetConsoleMode failed "
                  "(stdin may not be an actual console -- e.g. it was redirected)");
        return PASSWORD_ERR_IO;
    }

    fputs(promptText, stdout);
    fflush(stdout);

    /* Keep ENABLE_LINE_INPUT on -- Windows' own console keeps handling
     * Backspace normally. We only clear ENABLE_ECHO_INPUT, so nothing
     * is drawn to the screen while the user types. */
    DWORD newMode = originalMode & (DWORD)~ENABLE_ECHO_INPUT;
    if (!SetConsoleMode(hStdin, newMode)) {
        LOG_ERROR("Password_PromptHidden: SetConsoleMode failed");
        return PASSWORD_ERR_IO;
    }

    PasswordStatus status = PASSWORD_OK;
    size_t len = 0;

    if (fgets(buffer, (int)bufferSize, stdin) == NULL) {
        LOG_ERROR("Password_PromptHidden: fgets failed or hit EOF");
        status = PASSWORD_ERR_IO;
        goto restore;
    }

    len = strlen(buffer);
    if (len > 0 && buffer[len - 1] == '\n') {
        buffer[len - 1] = '\0';
    } else if (len == bufferSize - 1) {
        /* No newline found and the buffer is completely full -- the
         * typed input was longer than we can hold. Reject rather than
         * silently truncate (see prompt.h), and drain the rest of the
         * line from stdin so it doesn't corrupt whatever is read next. */
        int c;
        while ((c = fgetc(stdin)) != '\n' && c != EOF) {
            /* discard overflow */
        }
        SecureMem_Zero(buffer, bufferSize);
        status = PASSWORD_ERR_BUFFER_TOO_SMALL;
        goto restore;
    }

restore:
    /* The Enter keypress that ended input was never echoed either --
     * print the newline ourselves so the next output starts on its own
     * line. */
    fputc('\n', stdout);

    if (!SetConsoleMode(hStdin, originalMode)) {
        /* We still return whatever `status` already holds: failing to
         * restore echo is a real problem for the user's next console
         * interaction, so log it loudly, but it doesn't invalidate a
         * password we already successfully read. */
        LOG_ERROR("Password_PromptHidden: SetConsoleMode restore failed -- "
                  "console echo may remain disabled for this session");
    }

    return status;
}

PasswordStatus Password_PromptWithConfirmation(
    const char* promptText, const char* confirmText,
    char* buffer, size_t bufferSize)
{
    if (promptText == NULL || confirmText == NULL || buffer == NULL || bufferSize == 0) {
        return PASSWORD_ERR_INVALID_ARG;
    }

    PasswordStatus status = Password_PromptHidden(promptText, buffer, bufferSize);
    if (status != PASSWORD_OK) {
        return status;
    }

    /* Fixed-size scratch buffer capped at the project-wide maximum,
     * independent of the caller's bufferSize for `buffer` -- see
     * password_types.h. MSVC's C mode does not support C99 variable-
     * length arrays, so this can't be sized from bufferSize at runtime;
     * callers are expected to size `buffer` itself to
     * FL_PASSWORD_MAX_LEN + 1 in practice (see prompt.h). */
    char confirmBuffer[FL_PASSWORD_MAX_LEN + 1];

    status = Password_PromptHidden(confirmText, confirmBuffer, sizeof(confirmBuffer));
    if (status != PASSWORD_OK) {
        SecureMem_Zero(buffer, bufferSize);
        SecureMem_Zero(confirmBuffer, sizeof(confirmBuffer));
        return status;
    }

    size_t bufferLen = strlen(buffer);
    size_t confirmLen = strlen(confirmBuffer);

    /* Constant-time comparison. Not strictly load-bearing here the way
     * it is for comparing a stored verifier tag against a derived one,
     * but there's no reason to reach for a short-circuiting comparison
     * out of habit -- constant-time costs nothing and keeps the
     * convention uniform across the codebase. */
    bool match = (bufferLen == confirmLen) &&
                 (CRYPTO_memcmp(buffer, confirmBuffer, bufferLen) == 0);

    SecureMem_Zero(confirmBuffer, sizeof(confirmBuffer));

    if (!match) {
        SecureMem_Zero(buffer, bufferSize);
        return PASSWORD_ERR_MISMATCH;
    }

    return PASSWORD_OK;
}
