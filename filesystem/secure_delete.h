/*
 * secure_delete.h
 *
 * Best-effort overwrite-before-delete primitives backing the
 * repository's documented secure-deletion contract (docs/Security.md).
 *
 * THE CONTRACT, IN ONE PARAGRAPH: FolderLocker overwrites a file's
 * contents (single zero pass, written through to the media) before the
 * filesystem entry is unlinked. This is BEST EFFORT only. It is not,
 * and must never be documented as, a guarantee of physical erasure:
 * wear leveling on flash/SSD media, copy-on-write filesystems, volume
 * shadow copies and OS caches can all retain recoverable copies of the
 * original data. Callers must never claim "securely erased" -- only
 * "overwritten before deletion".
 */

#ifndef FOLDERLOCKER_FILESYSTEM_SECURE_DELETE_H
#define FOLDERLOCKER_FILESYSTEM_SECURE_DELETE_H

#include <stdbool.h>
#include <wchar.h>
#include "filesystem_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Returns true when the volume backing `path` is KNOWN to defeat
 * overwrite-based erasure entirely: ReFS (including Dev Drives) is
 * copy-on-write, so rewriting a file's logical extent leaves every
 * original block intact at rest and an overwrite is security theater.
 * Detection is by filesystem name via GetVolumeInformationW; anything
 * unrecognized (including NTFS, exFAT, FAT32 and third-party filters)
 * returns false, meaning "best effort may proceed" -- the honest
 * disclosure in docs/Security.md covers those media instead of a
 * refusal. A path whose volume cannot be determined also returns false
 * (best effort) rather than blocking cleanup paths that MUST run.
 */
bool FileSystem_VolumeDefeatsOverwrite(const wchar_t* path);

/*
 * Best-effort secure deletion of one regular file:
 *   1. clears the READONLY attribute if set;
 *   2. opens the file exclusively (GENERIC_WRITE, no sharing) with
 *      FILE_FLAG_WRITE_THROUGH;
 *   3. writes zeros over the exact current file length;
 *   4. flushes the handle to the media (FlushFileBuffers);
 *   5. unlinks the file (DeleteFileW).
 *
 * FAIL-CLOSED: any failure in steps 2-4 returns a nonzero
 * FileSystemStatus and LEAVES THE FILE IN PLACE. A partially
 * overwritten file is strictly better than a silently un-wiped delete
 * reported as success; callers treat any nonzero result as fatal for
 * the surrounding destructive operation.
 *
 * Directories are rejected (FS_ERR_INVALID_ARG): they carry no payload
 * content to wipe. Reparse points must NOT be passed here -- opening a
 * symlink would follow it and wipe the link's TARGET; tree deletion
 * code removes reparse points as links without calling this function.
 *
 * Mapping: FS_OK deleted; FS_ERR_NOT_FOUND path absent;
 * FS_ERR_INVALID_ARG NULL/empty/dir argument; FS_ERR_ACCESS_DENIED
 * could not open or clear attributes; FS_ERR_WINAPI everything else
 * (sharing violation, write/flush failure, unlink failure).
 */
FileSystemStatus FileSystem_SecureDeleteFile(const wchar_t* path);

#ifdef __cplusplus
}
#endif

#endif /* FOLDERLOCKER_FILESYSTEM_SECURE_DELETE_H */
