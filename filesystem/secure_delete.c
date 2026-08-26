/*
 * secure_delete.c
 *
 * Implementation of the best-effort overwrite-before-delete contract
 * declared in secure_delete.h. Deliberately small: no multi-pass
 * theater (a single overwrite is the defensible best effort on
 * rotating media and is explicitly NOT claimed to defeat wear leveling
 * on flash), no free-space scrubbing, no cryptographic erasure claims.
 */

#include "secure_delete.h"
#include <windows.h>
#include <string.h>
#include <wchar.h>
#include "../logging/logger.h"

/* 64 KiB matches the streaming chunk size used elsewhere in the
 * project; large enough that per-call overhead vanishes, small enough
 * to stay a stack-friendly constant (it is zero-initialized BSS). */
#define SECURE_DELETE_CHUNK (64u * 1024u)

static const unsigned char SECURE_DELETE_ZEROS[SECURE_DELETE_CHUNK] = {0};

bool FileSystem_VolumeDefeatsOverwrite(const wchar_t* path)
{
    if (!path || path[0] == L'\0') return false;

    /* Resolve whatever mount point actually backs the path (drive
     * letter, mounted folder, or volume GUID -- not just "X:"). */
    wchar_t volumePath[FL_MAX_EXTENDED_PATH];
    if (!GetVolumePathNameW(path, volumePath, FL_MAX_EXTENDED_PATH)) return false;

    wchar_t fileSystemName[64];
    if (!GetVolumeInformationW(volumePath, NULL, 0, NULL, NULL, NULL,
                               fileSystemName, (DWORD)(sizeof(fileSystemName) / sizeof(fileSystemName[0])))) {
        return false;
    }
    return _wcsicmp(fileSystemName, L"ReFS") == 0;
}

FileSystemStatus FileSystem_SecureDeleteFile(const wchar_t* path)
{
    if (!path || path[0] == L'\0') return FS_ERR_INVALID_ARG;

    DWORD attrs = GetFileAttributesW(path);
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        DWORD err = GetLastError();
        return (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND)
            ? FS_ERR_NOT_FOUND : FS_ERR_WINAPI;
    }
    if (attrs & FILE_ATTRIBUTE_DIRECTORY) return FS_ERR_INVALID_ARG;

    if ((attrs & FILE_ATTRIBUTE_READONLY) &&
        !SetFileAttributesW(path, attrs & ~FILE_ATTRIBUTE_READONLY)) {
        return FS_ERR_ACCESS_DENIED;
    }

    /* Exclusive open: if anything else holds the file, the operation
     * fails closed here rather than racing it. WRITE_THROUGH keeps the
     * overwrite from lingering in the cache's write-behind queue. */
    HANDLE handle = CreateFileW(path, GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH |
                                    FILE_FLAG_SEQUENTIAL_SCAN,
                                NULL);
    if (handle == INVALID_HANDLE_VALUE) {
        LOG_ERROR("SecureDeleteFile: could not open exclusively (GetLastError=%lu): %ls",
            GetLastError(), path);
        return FS_ERR_WINAPI;
    }

    LARGE_INTEGER size;
    if (!GetFileSizeEx(handle, &size) || size.QuadPart < 0) {
        CloseHandle(handle);
        return FS_ERR_WINAPI;
    }

    FileSystemStatus status = FS_OK;
    unsigned long long remaining = (unsigned long long)size.QuadPart;
    while (status == FS_OK && remaining > 0) {
        DWORD chunk = remaining > SECURE_DELETE_CHUNK ? SECURE_DELETE_CHUNK : (DWORD)remaining;
        DWORD written = 0;
        if (!WriteFile(handle, SECURE_DELETE_ZEROS, chunk, &written, NULL) || written != chunk) {
            status = FS_ERR_WINAPI;
        } else {
            remaining -= chunk;
        }
    }
    if (status == FS_OK && !FlushFileBuffers(handle)) status = FS_ERR_WINAPI;

    CloseHandle(handle);

    /* Fail closed: any wipe or flush problem leaves the file on disk. */
    if (status != FS_OK) return status;

    if (!DeleteFileW(path)) return FS_ERR_WINAPI;
    return FS_OK;
}
