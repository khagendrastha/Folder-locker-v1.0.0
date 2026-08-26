/*
 * filesystem_types.h
 *
 * Shared constants and the status enum for the filesystem module,
 * mirroring the pattern crypto_types.h and password_types.h already
 * established.
 */

#ifndef FOLDERLOCKER_FILESYSTEM_TYPES_H
#define FOLDERLOCKER_FILESYSTEM_TYPES_H

#ifdef __cplusplus
extern "C" {
#endif

typedef enum FileSystemStatus {
    FS_OK = 0,
    FS_ERR_INVALID_ARG,
    FS_ERR_NOT_FOUND,           /* rootPath does not exist */
    FS_ERR_NOT_A_DIRECTORY,     /* rootPath exists but is a file, not a directory */
    FS_ERR_ACCESS_DENIED,
    FS_ERR_PATH_TOO_LONG,
    FS_ERR_UNSUPPORTED_PATH,    /* e.g. a UNC (\\server\share\...) path -- see path_utils.h */
    FS_ERR_WINAPI               /* an unexpected Win32 API failure; see logs for GetLastError() */
} FileSystemStatus;

/*
 * Windows' traditional MAX_PATH (260) is the limit for non-prefixed
 * paths; this module bypasses it internally via the \\?\ extended-
 * length prefix (see path_utils.h), but fixed-size, non-recursive
 * buffers still need *some* upper bound. 32768 matches the documented
 * practical ceiling for \\?\-prefixed paths on NTFS.
 *
 * NOTE: this is only used for the small number of non-recursive,
 * single-instance buffers in this module (e.g. the root path in
 * FileSystem_TraverseFolder). The recursive traversal worker
 * deliberately does NOT use fixed buffers of this size per call --
 * see the comment in traverse.c for why that would risk stack
 * exhaustion on deeply nested folders.
 */
#define FL_MAX_EXTENDED_PATH 32768

#ifdef __cplusplus
}
#endif

#endif /* FOLDERLOCKER_FILESYSTEM_TYPES_H */
