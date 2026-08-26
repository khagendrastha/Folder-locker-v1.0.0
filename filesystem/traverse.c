/*
 * traverse.c
 *
 * See traverse.h for the full contract and security reasoning.
 */

#include "traverse.h"
#include "path_utils.h"
#include <windows.h>
#include <wchar.h>
#include <stdlib.h>
#include "../logging/logger.h"

/*
 * Internal recursive worker.
 *
 * MEMORY NOTE: this function allocates its working path buffers on the
 * HEAP (malloc/free), sized exactly to what each path needs, rather
 * than as fixed-size stack arrays. This function recurses once per
 * directory-nesting level -- if it instead declared, say, three
 * FL_MAX_EXTENDED_PATH-sized (32768 wchar_t / 64KB) buffers as local
 * variables, that cost would multiply by recursion depth, and a
 * sufficiently deeply nested folder structure could exhaust the
 * default ~1MB thread stack. Heap allocation, sized to the actual
 * string lengths involved, keeps peak memory proportional to nesting
 * depth rather than to a fixed per-level worst case.
 *
 * Returns the number of items (files, non-empty-subdir presence, empty
 * subdirs, and skipped reparse points) found directly within this
 * directory -- the CALLER uses a return value of 0 to decide whether
 * ITS OWN directory should be reported as empty.
 */
static size_t TraverseRecursive(
    const wchar_t* extendedDirPath,
    const wchar_t* relativePrefix,
    FileSystemVisitor visitor, void* userContext,
    size_t* outSkippedCount, size_t* outReparsePointCount)
{
    size_t dirPathLen = wcslen(extendedDirPath);
    size_t searchPatternLen = dirPathLen + 2; /* "\\*" */

    wchar_t* searchPattern = (wchar_t*)malloc((searchPatternLen + 1) * sizeof(wchar_t));
    if (searchPattern == NULL) {
        LOG_ERROR("TraverseRecursive: out of memory building search pattern for: %ls", extendedDirPath);
        if (outSkippedCount) (*outSkippedCount)++;
        return 0;
    }
    wcscpy_s(searchPattern, searchPatternLen + 1, extendedDirPath);
    wcscat_s(searchPattern, searchPatternLen + 1, L"\\*");

    WIN32_FIND_DATAW findData;
    HANDLE hFind = FindFirstFileW(searchPattern, &findData);
    free(searchPattern);

    if (hFind == INVALID_HANDLE_VALUE) {
        /* Windows always returns "." and ".." for any accessible
         * directory, even an empty one -- so reaching here means the
         * directory could not be enumerated at all (permissions, or a
         * race where it was removed between our caller's check and
         * this call), not that it's merely empty. */
        LOG_WARN("TraverseRecursive: could not enumerate directory (GetLastError=%lu): %ls",
                 GetLastError(), extendedDirPath);
        if (outSkippedCount) (*outSkippedCount)++;
        return 0;
    }

    size_t itemCount = 0;
    size_t relPrefixLen = wcslen(relativePrefix);

    do {
        if (wcscmp(findData.cFileName, L".") == 0 || wcscmp(findData.cFileName, L"..") == 0) {
            continue;
        }

        size_t nameLen = wcslen(findData.cFileName);
        size_t childFullPathLen = dirPathLen + 1 + nameLen; /* +1 for the joining backslash */
        size_t childRelativePathLen = (relPrefixLen == 0) ? nameLen : (relPrefixLen + 1 + nameLen);

        wchar_t* childFullPath = (wchar_t*)malloc((childFullPathLen + 1) * sizeof(wchar_t));
        wchar_t* childRelativePath = (wchar_t*)malloc((childRelativePathLen + 1) * sizeof(wchar_t));

        if (childFullPath == NULL || childRelativePath == NULL) {
            LOG_ERROR("TraverseRecursive: out of memory building child path for: %ls\\%ls",
                      extendedDirPath, findData.cFileName);
            free(childFullPath);
            free(childRelativePath);
            if (outSkippedCount) (*outSkippedCount)++;
            continue;
        }

        wcscpy_s(childFullPath, childFullPathLen + 1, extendedDirPath);
        wcscat_s(childFullPath, childFullPathLen + 1, L"\\");
        wcscat_s(childFullPath, childFullPathLen + 1, findData.cFileName);

        if (relPrefixLen == 0) {
            wcscpy_s(childRelativePath, childRelativePathLen + 1, findData.cFileName);
        } else {
            wcscpy_s(childRelativePath, childRelativePathLen + 1, relativePrefix);
            wcscat_s(childRelativePath, childRelativePathLen + 1, L"\\");
            wcscat_s(childRelativePath, childRelativePathLen + 1, findData.cFileName);
        }

        if (findData.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
            /* Deliberately skipped, not followed -- see traverse.h's
             * SECURITY note. It still counts toward itemCount: this
             * directory is not empty just because we chose not to
             * touch what's inside the link. */
            LOG_WARN("TraverseRecursive: skipping reparse point (symlink/junction), not following it: %ls",
                      childFullPath);
            if (outSkippedCount) (*outSkippedCount)++;
            if (outReparsePointCount) (*outReparsePointCount)++;
            itemCount++;
        } else if (findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            /* itemCount == 0 coming back from the recursive call is
             * ambiguous by itself: it means either "genuinely empty" OR
             * "FindFirstFileW itself failed for this subdirectory" (a
             * rare TOCTOU race, or a permissions problem) -- both paths
             * return 0. We disambiguate using the skip-counter delta:
             * a real enumeration failure always bumps outSkippedCount
             * by exactly one for itself, whereas a truly empty
             * directory bumps it by zero. Without this check, a
             * directory that failed to enumerate would be silently
             * misreported as an empty one. */
            size_t skippedBefore = outSkippedCount ? *outSkippedCount : 0;
            size_t childItemCount = TraverseRecursive(
                 childFullPath, childRelativePath, visitor, userContext, outSkippedCount, outReparsePointCount);
            size_t skippedDuringThisCall = (outSkippedCount ? *outSkippedCount : 0) - skippedBefore;

            if (childItemCount == 0 && skippedDuringThisCall == 0) {
                /* Genuinely empty subdirectory -- report it directly so
                 * a caller reconstructing the tree later doesn't lose
                 * it (an empty folder has no files to imply its
                 * existence). */
                FileSystemEntry entry;
                entry.relativePath = childRelativePath;
                entry.fullPath = childFullPath;
                entry.fileSizeBytes = 0;
                entry.isDirectory = true;
                if (visitor) visitor(&entry, userContext);
            }
            /* else: either it had skipped content (not truly empty) or
             * it failed to enumerate entirely (already logged and
             * counted inside the recursive call) -- either way, don't
             * misreport it as empty. */
            itemCount++;
        } else {
            unsigned long long fileSize =
                ((unsigned long long)findData.nFileSizeHigh << 32) | findData.nFileSizeLow;

            FileSystemEntry entry;
            entry.relativePath = childRelativePath;
            entry.fullPath = childFullPath;
            entry.fileSizeBytes = fileSize;
            entry.isDirectory = false;
            if (visitor) visitor(&entry, userContext);

            itemCount++;
        }

        free(childFullPath);
        free(childRelativePath);

    } while (FindNextFileW(hFind, &findData) != 0);

    FindClose(hFind);
    return itemCount;
}

FileSystemStatus FileSystem_TraverseFolderEx(
    const wchar_t* rootPath,
    FileSystemVisitor visitor, void* userContext,
    size_t* outSkippedCount, size_t* outReparsePointCount)
{
    if (rootPath == NULL || visitor == NULL) {
        return FS_ERR_INVALID_ARG;
    }

    /* Tracked internally unconditionally, regardless of whether the
     * caller wants to see it -- the root-failure-vs-empty
     * disambiguation below needs a real count to compare against, and
     * that must work correctly even when the caller passed NULL
     * because they don't care about the skip total themselves. */
    size_t skippedCount = 0;
    size_t reparsePointCount = 0;

    /* Single, non-recursive use -- fine as a fixed-size stack buffer
     * (see the memory note in TraverseRecursive for why the SAME
     * approach would NOT be fine inside the recursive function). */
    wchar_t extendedRoot[FL_MAX_EXTENDED_PATH];
    FileSystemStatus pathStatus = FileSystem_ToExtendedLengthPath(rootPath, extendedRoot, FL_MAX_EXTENDED_PATH);
    if (pathStatus != FS_OK) {
        return pathStatus;
    }

    DWORD attrs = GetFileAttributesW(extendedRoot);
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
            return FS_ERR_NOT_FOUND;
        }
        if (err == ERROR_ACCESS_DENIED) {
            return FS_ERR_ACCESS_DENIED;
        }
        LOG_ERROR("FileSystem_TraverseFolder: GetFileAttributesW failed (GetLastError=%lu) for: %ls",
                  err, extendedRoot);
        return FS_ERR_WINAPI;
    }
    if (!(attrs & FILE_ATTRIBUTE_DIRECTORY)) {
        return FS_ERR_NOT_A_DIRECTORY;
    }

    size_t rootItemCount = TraverseRecursive(extendedRoot, L"", visitor, userContext, &skippedCount, &reparsePointCount);

    if (outSkippedCount) {
        *outSkippedCount = skippedCount;
    }
    if (outReparsePointCount) {
        *outReparsePointCount = reparsePointCount;
    }

    if (rootItemCount == 0 && skippedCount > 0) {
        /* The root itself failed to enumerate (FindFirstFileW failed
         * inside TraverseRecursive) -- a rare TOCTOU race or a
         * permissions problem that appeared after our GetFileAttributesW
         * check above. Already logged inside TraverseRecursive; here we
         * make sure this surfaces as a real error rather than silently
         * looking identical to "the folder is empty." */
        return FS_ERR_WINAPI;
    }

    if (rootItemCount == 0) {
        /* Genuinely empty -- report the root itself explicitly, rather
         * than leaving the caller with zero visitor calls and no way to
         * distinguish "empty folder" from "traversal silently did
         * nothing." */
        FileSystemEntry entry;
        entry.relativePath = L"";
        entry.fullPath = extendedRoot;
        entry.fileSizeBytes = 0;
        entry.isDirectory = true;
        visitor(&entry, userContext);
    }

    return FS_OK;
}

FileSystemStatus FileSystem_TraverseFolder(
    const wchar_t* rootPath,
    FileSystemVisitor visitor, void* userContext,
    size_t* outSkippedCount)
{
    return FileSystem_TraverseFolderEx(rootPath, visitor, userContext, outSkippedCount, NULL);
}
