/*
 * path_utils.h
 *
 * Extended-length (\\?\-prefixed) path handling, used by every other
 * function in this module so callers never have to think about
 * Windows' traditional 260-character MAX_PATH limit themselves.
 */

#ifndef FOLDERLOCKER_FILESYSTEM_PATH_UTILS_H
#define FOLDERLOCKER_FILESYSTEM_PATH_UTILS_H

#include <stddef.h>
#include "filesystem_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Converts `inputPath` (which may be relative, may use forward or back
 * slashes, and may or may not already be \\?\-prefixed) into a fully
 * qualified, \\?\-prefixed absolute path, written into `outputBuffer`
 * (which must be at least FL_MAX_EXTENDED_PATH wchar_t's -- callers
 * should just declare `wchar_t buf[FL_MAX_EXTENDED_PATH];`).
 *
 * This is what lets every other function in this module transparently
 * handle paths longer than the traditional MAX_PATH (260 characters),
 * without depending on the target machine having Windows' "Enable Long
 * Paths" policy turned on -- that policy is a *system-wide* opt-in
 * outside this application's control, whereas the \\?\ prefix works
 * unconditionally on any Windows 10/11 machine, regardless of that
 * setting.
 *
 * Internally this also calls GetFullPathNameW to resolve the path to
 * an absolute one and collapse "." / ".." components -- the \\?\
 * prefix form does NOT do this for us; extended-length paths are taken
 * completely literally by the OS, so a non-canonical path passed
 * through unchanged would simply fail to resolve.
 *
 * KNOWN LIMITATION: UNC paths (\\server\share\...) are not yet
 * supported -- they need a different prefix form
 * (\\?\UNC\server\share\...) that this function does not currently
 * produce. Passing one returns FS_ERR_UNSUPPORTED_PATH rather than
 * silently doing the wrong thing. See DeveloperNotes.md.
 */
FileSystemStatus FileSystem_ToExtendedLengthPath(
    const wchar_t* inputPath,
    wchar_t* outputBuffer, size_t outputBufferChars);

#ifdef __cplusplus
}
#endif

#endif /* FOLDERLOCKER_FILESYSTEM_PATH_UTILS_H */
