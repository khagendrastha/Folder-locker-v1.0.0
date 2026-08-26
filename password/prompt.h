/*
 * prompt.h
 *
 * Reads a password from the console without echoing it.
 *
 * DESIGN NOTE: we disable console echo (via GetConsoleMode/
 * SetConsoleMode, clearing ENABLE_ECHO_INPUT) and then read a normal
 * line with fgets(), rather than reading character-by-character with
 * _getch() and manually drawing '*' for each keystroke. We considered
 * both:
 *   - Character-by-character with '*' masking gives visual feedback
 *     (the user sees something happen per keystroke), but means we
 *     have to reimplement backspace handling, Unicode input handling,
 *     and line editing ourselves -- a surprising amount of subtlety to
 *     get right for what looks like a small feature.
 *   - Disabling ENABLE_ECHO_INPUT while leaving ENABLE_LINE_INPUT on
 *     means Windows' own console line-editing (including backspace)
 *     keeps working exactly as it always does -- we just don't see
 *     anything on screen. No visual feedback at all while typing (not
 *     even asterisks), which can feel like nothing is happening, but
 *     it's simpler, more robust, and it's the same UX pattern used by
 *     `sudo` and many other password prompts.
 * We chose the second approach deliberately, prioritizing correctness
 * and simplicity over keystroke feedback. Adding '*' masking later
 * would require switching to the character-by-character approach and
 * is a reasonable future improvement, not a correctness issue with
 * this one.
 */

#ifndef FOLDERLOCKER_PASSWORD_PROMPT_H
#define FOLDERLOCKER_PASSWORD_PROMPT_H

#include <stddef.h>
#include "password_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Prints `promptText`, then reads a password from the console with
 * echo disabled, storing the null-terminated result in `buffer`.
 *
 * buffer/bufferSize: caller-owned output buffer. bufferSize must be at
 * least 1. Input longer than bufferSize-1 characters is rejected with
 * PASSWORD_ERR_BUFFER_TOO_SMALL rather than silently truncated --
 * silently truncating a password is a correctness bug nobody would
 * notice until their "correct" password stopped working the next time
 * this program derived a different key from the truncated version.
 * Callers should size buffers to FL_PASSWORD_MAX_LEN + 1.
 *
 * The caller owns `buffer` after this call and is responsible for
 * zeroing it with SecureMem_Zero() once it's no longer needed -- this
 * function only fills it.
 *
 * Returns PASSWORD_ERR_IO if not running in an actual console (e.g.
 * stdin has been redirected from a file) -- there is no echo to
 * disable in that case, and this function does not fall back to a
 * silently-echoed read.
 */
PasswordStatus Password_PromptHidden(const char* promptText, char* buffer, size_t bufferSize);

/*
 * Prompts twice ("Enter password" / "Confirm password" -- caller
 * supplies both prompt strings) and requires both entries to match.
 * For SETTING a new password (initial lock, or password change) --
 * never used when checking an existing password against a stored
 * verifier, where there's nothing to "confirm" against except the
 * container itself.
 *
 * Does NOT check password strength -- that's Password_CheckPolicy's
 * job (policy.h), deliberately kept separate so this function is only
 * about I/O and matching, not policy. Callers building an interactive
 * flow (e.g. the future `ui` module) are expected to call
 * Password_CheckPolicy themselves and re-prompt on failure.
 *
 * On a mismatch, `buffer` is zeroed before returning
 * PASSWORD_ERR_MISMATCH -- there's no reason to leave a half-confirmed
 * password sitting in memory.
 */
PasswordStatus Password_PromptWithConfirmation(
    const char* promptText, const char* confirmText,
    char* buffer, size_t bufferSize);

#ifdef __cplusplus
}
#endif

#endif /* FOLDERLOCKER_PASSWORD_PROMPT_H */
