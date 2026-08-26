/*
 * test_fs_helpers.h
 *
 * Windows-filesystem test fixtures shared by test_filesystem.c and
 * test_service.c: disposable temp-directory teardown, byte-exact file
 * writers/readers, truncation/copy utilities, and a directory-junction
 * creator (junctions, unlike symlinks, need no elevation or Developer
 * Mode, so reparse-point coverage can be deterministic).
 *
 * Everything here is TEST INFRASTRUCTURE ONLY -- none of it ships in
 * the product modules (see DeveloperNotes.md: recursive deletion was
 * deliberately kept out of the shipped filesystem module).
 */

#ifndef FOLDERLOCKER_TEST_FS_HELPERS_H
#define FOLDERLOCKER_TEST_FS_HELPERS_H

#include <windows.h>
#include <winioctl.h>
#include <wchar.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>

/* Mirrors traverse.c's own reparse-point safety: a directory-type
 * reparse point is removed as a link, never followed into its target. */
static void TestSupport_RecursiveDelete(const wchar_t* path)
{
    wchar_t searchPattern[1040];
    swprintf_s(searchPattern, 1040, L"%ls\\*", path);

    WIN32_FIND_DATAW findData;
    HANDLE hFind = FindFirstFileW(searchPattern, &findData);
    if (hFind == INVALID_HANDLE_VALUE) {
        RemoveDirectoryW(path); /* harmless no-op if it doesn't exist */
        return;
    }

    do {
        if (wcscmp(findData.cFileName, L".") == 0 || wcscmp(findData.cFileName, L"..") == 0) {
            continue;
        }

        wchar_t childPath[1040];
        swprintf_s(childPath, 1040, L"%ls\\%ls", path, findData.cFileName);

        if (findData.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
            RemoveDirectoryW(childPath); /* remove the link itself, never its target */
        } else if (findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            TestSupport_RecursiveDelete(childPath);
            RemoveDirectoryW(childPath);
        } else {
            DeleteFileW(childPath);
        }
    } while (FindNextFileW(hFind, &findData) != 0);

    FindClose(hFind);
    RemoveDirectoryW(path);
}

static bool TestSupport_FileExists(const wchar_t* path)
{
    return GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES;
}

/* Non-recursive: true when the directory exists and contains at least one
 * entry (file or subdirectory). A missing path reports false. */
static bool TestSupport_DirectoryHasEntries(const wchar_t* path)
{
    wchar_t pattern[1024];
    if (_snwprintf_s(pattern, 1024, _TRUNCATE, L"%s\\*", path) == -1) {
        return false;
    }
    WIN32_FIND_DATAW findData;
    HANDLE find = FindFirstFileW(pattern, &findData);
    if (find == INVALID_HANDLE_VALUE) {
        return false;
    }
    bool found = false;
    do {
        if (wcscmp(findData.cFileName, L".") == 0 || wcscmp(findData.cFileName, L"..") == 0) {
            continue;
        }
        found = true;
        break;
    } while (FindNextFileW(find, &findData));
    FindClose(find);
    return found;
}

static bool TestSupport_WriteFileBytes(const wchar_t* path, const unsigned char* bytes, size_t length)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    DWORD written = 0;
    BOOL ok = TRUE;
    if (length > 0) {
        ok = WriteFile(h, bytes, (DWORD)length, &written, NULL) && written == length;
    }
    CloseHandle(h);
    return ok != FALSE;
}

/* Reads a whole file into a malloc'd buffer (caller frees). */
static bool TestSupport_ReadWholeFile(const wchar_t* path, unsigned char** outBytes, size_t* outLength)
{
    *outBytes = NULL; *outLength = 0;
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    LARGE_INTEGER size;
    if (!GetFileSizeEx(h, &size) || size.QuadPart < 0 || (unsigned long long)size.QuadPart > SIZE_MAX) {
        CloseHandle(h);
        return false;
    }
    size_t length = (size_t)size.QuadPart;
    unsigned char* bytes = (unsigned char*)malloc(length ? length : 1);
    if (!bytes) { CloseHandle(h); return false; }
    DWORD readTotal = 0;
    BOOL ok = TRUE;
    while (ok && readTotal < length) {
        DWORD chunk = 0;
        ok = ReadFile(h, bytes + readTotal, (DWORD)(length - readTotal), &chunk, NULL) && chunk > 0;
        readTotal += chunk;
    }
    CloseHandle(h);
    if (!ok && readTotal != length) { free(bytes); return false; }
    *outBytes = bytes; *outLength = length;
    return true;
}

static bool TestSupport_FileIdentical(const wchar_t* pathA, const wchar_t* pathB)
{
    unsigned char* a = NULL; unsigned char* b = NULL; size_t aLen = 0, bLen = 0;
    if (!TestSupport_ReadWholeFile(pathA, &a, &aLen)) return false;
    if (!TestSupport_ReadWholeFile(pathB, &b, &bLen)) { free(a); return false; }
    bool equal = aLen == bLen && (aLen == 0 || memcmp(a, b, aLen) == 0);
    free(a); free(b);
    return equal;
}

static bool TestSupport_CopyFileSimple(const wchar_t* source, const wchar_t* destination)
{
    return CopyFileW(source, destination, FALSE) != FALSE;
}

static bool TestSupport_TruncateFile(const wchar_t* path, unsigned long long newSize)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    LARGE_INTEGER position;
    position.QuadPart = (LONGLONG)newSize;
    BOOL ok = SetFilePointerEx(h, position, NULL, FILE_BEGIN) && SetEndOfFile(h);
    CloseHandle(h);
    return ok != FALSE;
}

/* Inverts one byte at `offset` -- the primitive for deterministic
 * container-tampering tests. */
static bool TestSupport_FlipByte(const wchar_t* path, unsigned long long offset)
{
    unsigned char* bytes = NULL;
    size_t length = 0;
    if (!TestSupport_ReadWholeFile(path, &bytes, &length)) return false;
    if ((unsigned long long)length <= offset) { free(bytes); return false; }
    bytes[offset] ^= 0xFF;
    bool ok = TestSupport_WriteFileBytes(path, bytes, length);
    free(bytes);
    return ok;
}

static void TestSupport_Put16(unsigned char* p, unsigned short v) { memcpy(p, &v, 2); }
static void TestSupport_Put32(unsigned char* p, unsigned long v) { memcpy(p, &v, 4); }

/* Creates a real NTFS directory junction (mount point) -- unlike
 * symlinks this needs neither elevation nor Developer Mode, so
 * reparse-point tests can be deterministic. Returns false only if the
 * environment genuinely cannot host a junction (callers may then SKIP
 * rather than FAIL).
 *
 * Buffer layout follows [MS-FSCC] REPARSE_DATA_BUFFER for
 * IO_REPARSE_TAG_MOUNT_POINT:
 *   0  ReparseTag (4)         8  SubstituteNameOffset (2)
 *   4  ReparseDataLength (2) 10  SubstituteNameLength (2)
 *   6  Reserved (2)          12  PrintNameOffset (2)
 *                          14  PrintNameLength (2)
 *   16  PathBuffer: substitute name, its NUL terminator, then the
 *       (empty) print name's NUL terminator.
 * ReparseDataLength counts ONLY the bytes after the common 8-byte
 * header: the four offset/length fields (8) + substitute bytes +
 * substitute NUL (2) + print-name NUL (2). Verified empirically
 * against FSCTL_SET_REPARSE_POINT: layouts omitting either NUL are
 * rejected with ERROR_INVALID_REPARSE_DATA. */
static bool TestSupport_CreateDirectoryJunction(const wchar_t* linkPath, const wchar_t* targetPath)
{
    if (!CreateDirectoryW(linkPath, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) {
        return false;
    }
    wchar_t substitute[1040];
    if (swprintf_s(substitute, 1040, L"\\??\\%ls", targetPath) < 0) {
        return false;
    }
    size_t substituteBytes = wcslen(substitute) * sizeof(wchar_t);
    size_t inputSize = 16 + substituteBytes + 4;
    unsigned char buffer[512];
    if (inputSize > sizeof(buffer)) {
        return false;
    }
    memset(buffer, 0, sizeof(buffer));
    TestSupport_Put32(buffer + 0, 0xA0000003ul); /* IO_REPARSE_TAG_MOUNT_POINT */
    TestSupport_Put16(buffer + 4, (unsigned short)(8 + substituteBytes + 4));
    TestSupport_Put16(buffer + 6, 0);            /* reserved */
    TestSupport_Put16(buffer + 8, 0);            /* SubstituteNameOffset */
    TestSupport_Put16(buffer + 10, (unsigned short)substituteBytes);
    TestSupport_Put16(buffer + 12, (unsigned short)(substituteBytes + 2)); /* PrintNameOffset */
    TestSupport_Put16(buffer + 14, 0);           /* PrintNameLength (empty) */
    memcpy(buffer + 16, substitute, substituteBytes);
    /* bytes [16 + substituteBytes, inputSize) stay zero: the substitute
     * name's NUL and the empty print name's NUL. */

    HANDLE h = CreateFileW(linkPath, GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                           FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    DWORD returned = 0;
    BOOL ok = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, buffer, (DWORD)inputSize,
                              NULL, 0, &returned, NULL);
    CloseHandle(h);
    return ok != FALSE;
}

#endif /* FOLDERLOCKER_TEST_FS_HELPERS_H */
