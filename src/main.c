#include <windows.h>
#include <stdio.h>
#include <stdbool.h>
#include <string.h>
#include "../logging/logger.h"
#include "../password/prompt.h"
#include "../password/password_types.h"
#include "../config/config.h"
#include "../crypto/secure_mem.h"
#include "../tools/kdf_bench_core.h"
#include "app_service.h"
#include "../include/version.h"

#define PASSWORD_BUFFER_SIZE (FL_PASSWORD_MAX_LEN + 1)

static const char* PasswordStatusText(PasswordStatus status)
{
    switch (status) {
        case PASSWORD_ERR_TOO_WEAK: return "password must be at least 8 characters and not a common password";
        case PASSWORD_ERR_MISMATCH: return "password confirmation did not match";
        case PASSWORD_ERR_BUFFER_TOO_SMALL: return "password is too long";
        case PASSWORD_ERR_IO: return "console input failed";
        case PASSWORD_ERR_INVALID_ARG: return "invalid password input";
        case PASSWORD_ERR_CRYPTO: return "cryptographic operation failed";
        default: return "unknown password error";
    }
}

static void Progress(FolderLockerStage stage, unsigned int percent, void* context)
{
    (void)context;
    if (stage == FL_STAGE_SCANNING) printf("Scanning and processing source folder...\n");
    else if (stage == FL_STAGE_ENCRYPTING) printf("Encrypting container...\n");
    else if (stage == FL_STAGE_VERIFYING) printf("Verifying container...\n");
    else if (stage == FL_STAGE_RESTORING) printf("Restoring folder...\n");
    else if (stage == FL_STAGE_COMPLETE) printf("Operation complete (%u%%).\n", percent);
}

/* Module 14: the service reports safety-relevant refusals through this
 * callback so the CLI explains them in plain text (the GUI renders the
 * equivalent messages from the same codes). */
static void CliError(FolderLockerError error, void* context)
{
    (void)context;
    if (error == FL_ERROR_REPARSE_POINT) fprintf(stderr, "Aborted: the source folder contains a symbolic link, junction, or other reparse point; these entries are not supported.\n");
    else if (error == FL_ERROR_SECURE_DELETE_UNSUPPORTED) fprintf(stderr, "--delete-original refused: this volume (for example ReFS or a Dev Drive) is copy-on-write, so overwrite-before-delete cannot be honored. The verified container was kept and the original folder was left untouched.\n");
    else fprintf(stderr, "A filesystem error occurred; the operation was aborted safely.\n");
}

static void PrintUsage(void)
{ printf("FolderLocker v%s\nUsage:\n  FolderLocker lock <folder> <container.flkr> [--delete-original]\n  FolderLocker unlock <container.flkr> <destination-folder>\n  FolderLocker change-password <container.flkr>\n  FolderLocker kdf-bench [--target-ms N] [--runs N] [--quick]\n  FolderLocker --version\n\nExit codes are defined in src/exit_codes.h.\n\nDeletion note: --delete-original overwrites each original file once\n(best effort) before deleting it; recovery from flash or SSD media\ncannot be ruled out. See docs/Security.md.\n", FL_VERSION_STRING); }

int wmain(int argc, wchar_t* argv[])
{
    if (argc >= 2 && _wcsicmp(argv[1], L"--version") == 0) { printf("FolderLocker v%s\n", FL_VERSION_STRING); return FL_EXIT_SUCCESS; }
    /* kdf-bench is an explicit administrative mode that does not read
     * any config or log file; handle it before those initialisations so
     * a missing/corrupt folderlocker.conf never blocks the benchmark. */
    if (argc >= 2 && _wcsicmp(argv[1], L"kdf-bench") == 0) {
        unsigned int targetMs = 500u;
        int refineRuns = 3;
        bool quick = false;
        for (int i = 2; i < argc; i++) {
            if (wcscmp(argv[i], L"--target-ms") == 0 && i + 1 < argc) {
                unsigned long parsed = wcstoul(argv[++i], NULL, 10);
                if (parsed < 50u || parsed > 10000u) { fprintf(stderr, "--target-ms must be between 50 and 10000\n"); return 2; }
                targetMs = (unsigned int)parsed;
            } else if (wcscmp(argv[i], L"--runs") == 0 && i + 1 < argc) {
                unsigned long parsed = wcstoul(argv[++i], NULL, 10);
                if (parsed < 1u || parsed > 9u) { fprintf(stderr, "--runs must be between 1 and 9\n"); return 2; }
                refineRuns = (int)parsed;
            } else if (wcscmp(argv[i], L"--quick") == 0) { quick = true; }
            else { fprintf(stderr, "unknown argument '%ls'\n", argv[i]); return 2; }
        }
        return KdfBench_Run(targetMs, refineRuns, quick, stdout);
    }

    FolderLockerConfig config; Config_SetDefaults(&config);
    ConfigStatus configStatus = Config_Load(L"folderlocker.conf", &config);
    if (configStatus != CONFIG_OK && configStatus != CONFIG_ERR_NOT_FOUND) { fprintf(stderr, "Invalid folderlocker.conf (status %d).\n", configStatus); return FL_EXIT_CONFIGURATION; }
    if (!Logger_Init("folderlocker.log", config.minLogLevel)) { fprintf(stderr, "Fatal: could not open log file.\n"); return 1; }
    bool lock = argc >= 2 && _wcsicmp(argv[1], L"lock") == 0, unlock = argc >= 2 && _wcsicmp(argv[1], L"unlock") == 0, change = argc >= 2 && _wcsicmp(argv[1], L"change-password") == 0;
    bool deleteOriginal = argc == 5 && _wcsicmp(argv[4], L"--delete-original") == 0; int result = FL_EXIT_INVALID_ARGUMENTS;
    FolderLockerServiceOptions options = {&config, Progress, NULL, CliError, NULL}; char password[PASSWORD_BUFFER_SIZE] = {0}, newPassword[PASSWORD_BUFFER_SIZE] = {0};
    if ((!lock && !unlock && !change) || (lock && argc != 4 && !deleteOriginal) || (lock && argc == 5 && !deleteOriginal) || (unlock && argc != 4) || (change && argc != 3)) PrintUsage();
    else if (lock) {
        PasswordStatus ps = Password_PromptWithConfirmation("Enter new password: ", "Confirm password: ", password, sizeof(password));
        if (ps != PASSWORD_OK) { result = FL_EXIT_INTERNAL; fprintf(stderr, "Password entry failed (status %d): %s.\n", ps, PasswordStatusText(ps)); }
        else { result = FolderLockerService_Lock(argv[2], argv[3], deleteOriginal, password, sizeof(password), &options); if (result == 0) printf("Container created successfully at %ls.\n", argv[3]); if (result == 0 && deleteOriginal) printf("The original folder was overwritten (best effort) and deleted; recovery from flash media cannot be ruled out.\n"); }
    } else if (unlock) {
        PasswordStatus ps = Password_PromptHidden("Password: ", password, sizeof(password));
        if (ps != PASSWORD_OK) { result = FL_EXIT_INTERNAL; fprintf(stderr, "Password entry failed (status %d): %s.\n", ps, PasswordStatusText(ps)); }
        else { result = FolderLockerService_Unlock(argv[2], argv[3], password, sizeof(password), &options); if (result == 0) printf("Folder restored successfully. The container was retained.\n"); }
    } else {
        PasswordStatus ps = Password_PromptHidden("Current password: ", password, sizeof(password));
        if (ps == PASSWORD_OK) ps = Password_PromptWithConfirmation("New password: ", "Confirm new password: ", newPassword, sizeof(newPassword));
        if (ps != PASSWORD_OK) { result = FL_EXIT_INTERNAL; fprintf(stderr, "Password entry failed (status %d): %s.\n", ps, PasswordStatusText(ps)); }
        else { result = FolderLockerService_ChangePassword(argv[2], password, sizeof(password), newPassword, sizeof(newPassword), &options); if (result == 0) printf("Password changed successfully.\n"); else if (result == FL_EXIT_WEAK_PASSWORD) fprintf(stderr, "The new password does not meet the minimum policy (at least 8 characters, not a common password).\n"); else if (result == FL_EXIT_AUTHENTICATION) fprintf(stderr, "The current password is incorrect.\n"); else if (result == FL_EXIT_INTEGRITY) fprintf(stderr, "The container failed integrity verification; it may be corrupted or tampered with.\n"); else if (result == FL_EXIT_FILESYSTEM) fprintf(stderr, "A filesystem error occurred while rebuilding the container.\n"); }
    }
    SecureMem_Zero(password, sizeof(password)); SecureMem_Zero(newPassword, sizeof(newPassword)); Logger_Shutdown(); return result;
}
