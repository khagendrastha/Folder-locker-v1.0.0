#ifndef FOLDERLOCKER_APP_SERVICE_H
#define FOLDERLOCKER_APP_SERVICE_H

#include <stdbool.h>
#include <stddef.h>
#include "exit_codes.h"
#include "../config/config.h"
#include "../password/password_types.h"
#include "../filesystem/filesystem_types.h"

typedef enum FolderLockerStage {
    FL_STAGE_VALIDATING = 0,
    FL_STAGE_DERIVING_KEYS,
    FL_STAGE_SCANNING,
    FL_STAGE_ENCRYPTING,
    FL_STAGE_VERIFYING,
    FL_STAGE_RESTORING,
    FL_STAGE_CHANGING_PASSWORD,
    FL_STAGE_COMPLETE
} FolderLockerStage;

typedef enum FolderLockerError {
    FL_ERROR_NONE = 0,
    FL_ERROR_REPARSE_POINT,
    FL_ERROR_FILESYSTEM,
    /* Module 18: the final verified unlock tree could not be published
     * into the destination because Windows refused the rename with
     * ERROR_ACCESS_DENIED. Fail-closed: nothing was published and the
     * staging tree was removed. Reported so the GUI can give an
     * actionable message. */
    FL_ERROR_UNLOCK_ACCESS_DENIED,
    /* Module 14: a user-requested destructive operation was refused
     * because the destination volume (ReFS / Dev Drive) is
     * copy-on-write, so the promised overwrite-before-delete cannot be
     * honored. Fail-closed: nothing was destroyed. */
    FL_ERROR_SECURE_DELETE_UNSUPPORTED
} FolderLockerError;

typedef void (*FolderLockerErrorCallback)(FolderLockerError error, void* context);

typedef void (*FolderLockerProgressCallback)(FolderLockerStage stage, unsigned int percent, void* context);

typedef struct FolderLockerServiceOptions {
    const FolderLockerConfig* config;
    FolderLockerProgressCallback progress;
    void* progressContext;
    FolderLockerErrorCallback error;
    void* errorContext;
} FolderLockerServiceOptions;

int FolderLockerService_Lock(const wchar_t* folderPath, const wchar_t* containerPath,
    bool deleteOriginal, char* password, size_t passwordLength,
    const FolderLockerServiceOptions* options);
int FolderLockerService_Unlock(const wchar_t* containerPath, const wchar_t* destinationPath,
    char* password, size_t passwordLength, const FolderLockerServiceOptions* options);
int FolderLockerService_ChangePassword(const wchar_t* containerPath,
    char* oldPassword, size_t oldPasswordLength, char* newPassword, size_t newPasswordLength,
    const FolderLockerServiceOptions* options);

/*
 * Module 14 stale-artifact housekeeping (contract in docs/Security.md).
 * Both functions are strictly pattern- and age-gated: they only ever
 * touch entries in the PARENT directory of the given anchor whose name
 * FolderLocker itself generates, that are not reparse points, and
 * whose last-write time is older than one hour (so a concurrently
 * running operation's live artifacts are never touched). Everything
 * else is ignored. Returns the number of stale artifacts removed, or
 * -1 on invalid arguments. Individual removal failures are logged and
 * skipped -- they never fail a surrounding operation.
 *
 * CleanupStaleStaging scans for `.fldlstage-XXXXXXXXXXXXXXXX`
 * directories (the transactional-unlock staging namespace; 16 hex
 * chars) next to `anchorPath`. Unlock calls this for both the
 * destination parent (where staging trees actually live) and the
 * container parent.
 *
 * CleanupStaleChangeTemps scans for `<container>.new` and
 * `<container>.part-XXXXXXXX.tmp` leftovers of an interrupted password
 * change next to `containerPath` (8 hex chars). The .part temps hold
 * decrypted plaintext and are wiped via FileSystem_SecureDeleteFile;
 * `.new` holds ciphertext and is plainly deleted.
 */
int FolderLockerService_CleanupStaleStaging(const wchar_t* anchorPath);
int FolderLockerService_CleanupStaleChangeTemps(const wchar_t* containerPath);

#endif
