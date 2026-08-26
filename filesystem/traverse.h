/*
 * traverse.h
 *
 * Recursive folder traversal with a visitor callback -- reports every
 * regular file and every genuinely empty directory found under a root
 * path, while deliberately refusing to follow symlinks/junctions
 * discovered along the way. See the SECURITY note below.
 */

#ifndef FOLDERLOCKER_FILESYSTEM_TRAVERSE_H
#define FOLDERLOCKER_FILESYSTEM_TRAVERSE_H

#include <stddef.h>
#include <stdbool.h>
#include "filesystem_types.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct FileSystemEntry {
    /* Relative to the traversal root, backslash-separated, no leading
     * slash. Empty string only in the special case where the entire
     * root folder is empty (see below). */
    const wchar_t* relativePath;
    /* Fully-qualified, \\?\-prefixed absolute path on disk. */
    const wchar_t* fullPath;
    /* 0 for directories. */
    unsigned long long fileSizeBytes;
    /* True only for EMPTY directories -- a non-empty directory is
     * never visited directly; its existence is implied by its files'
     * relative paths, which is all a caller reconstructing the tree
     * later needs. */
    bool isDirectory;
} FileSystemEntry;

/*
 * IMPORTANT: the pointers inside `entry` are only valid for the
 * duration of this call. Copy anything you need to keep -- the
 * buffers they point to are freed immediately after the visitor
 * returns.
 */
typedef void (*FileSystemVisitor)(const FileSystemEntry* entry, void* userContext);

typedef void (*FileSystemErrorCallback)(bool reparsePoint, void* userContext);

/*
 * Recursively walks every file under `rootPath`, invoking `visitor`
 * once per regular file and once per genuinely empty directory
 * (including the root itself, if the whole folder is empty -- in that
 * case `visitor` is called exactly once, with relativePath = L"").
 *
 * SECURITY: reparse points (symlinks and junctions) encountered DURING
 * traversal are skipped, not followed -- logged via LOG_WARN and
 * counted in *outSkippedCount, but never recursed into and never
 * passed to `visitor`. This prevents a symlink planted inside the
 * folder being locked from causing files outside that folder to be
 * silently read, encrypted, or (later) deleted -- a real directory-
 * traversal/symlink-escape risk, not a hypothetical one, and it also
 * avoids infinite recursion from a cyclic junction. This policy only
 * applies to reparse points found *during* recursion -- `rootPath`
 * itself may be a symlink/junction (the caller chose it explicitly),
 * and traversal proceeds normally inside whatever it resolves to.
 *
 * `rootPath` may be relative or absolute and does not need to already
 * be \\?\-prefixed -- this function calls
 * FileSystem_ToExtendedLengthPath internally. See path_utils.h for the
 * one current limitation (UNC paths).
 *
 * `outSkippedCount` may be NULL if the caller doesn't need it. Skipped
 * entries include both reparse points (skipped by policy) and entries
 * that couldn't be accessed (skipped due to an error) -- check the log
 * for exactly what happened and why in either case.
 *
 * Returns FS_ERR_NOT_FOUND / FS_ERR_NOT_A_DIRECTORY if rootPath itself
 * doesn't exist or isn't a directory. A per-entry problem encountered
 * DURING recursion (an inaccessible subdirectory, a reparse point, a
 * pathologically long individual name) does NOT abort the whole
 * traversal -- only a problem with rootPath itself does.
 */
FileSystemStatus FileSystem_TraverseFolder(
    const wchar_t* rootPath,
    FileSystemVisitor visitor, void* userContext,
    size_t* outSkippedCount);

FileSystemStatus FileSystem_TraverseFolderEx(
    const wchar_t* rootPath,
    FileSystemVisitor visitor, void* userContext,
    size_t* outSkippedCount, size_t* outReparsePointCount);

#ifdef __cplusplus
}
#endif

#endif /* FOLDERLOCKER_FILESYSTEM_TRAVERSE_H */
