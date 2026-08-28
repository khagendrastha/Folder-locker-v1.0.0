#include "cli_validation.h"
#include <windows.h>
#include <stdio.h>
#include <stdbool.h>
#include <wchar.h>
#include "../filesystem/path_utils.h"

static bool HasFlkrExtension(const wchar_t* path)
{
    const wchar_t* dot = wcsrchr(path, L'.');
    return dot != NULL && _wcsicmp(dot, L".flkr") == 0 && dot != path;
}

static bool CanonicalizePath(const wchar_t* input, wchar_t output[FL_MAX_EXTENDED_PATH])
{
    if (FileSystem_ToExtendedLengthPath(input, output, FL_MAX_EXTENDED_PATH) != FS_OK) return false;
    DWORD attrs = GetFileAttributesW(output);
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        /* A new output file has no handle to canonicalize. Normalize its
         * existing parent instead, so an 8.3 alias such as SUDARS~1 cannot
         * bypass the source/output containment comparison. */
        wchar_t parent[FL_MAX_EXTENDED_PATH];
        if (wcscpy_s(parent, FL_MAX_EXTENDED_PATH, output) != 0) return false;
        wchar_t* slash = wcsrchr(parent, L'\\');
        if (!slash || slash == parent || slash == parent + 6) return true;
        wchar_t suffix[FL_MAX_EXTENDED_PATH];
        if (wcscpy_s(suffix, FL_MAX_EXTENDED_PATH, slash) != 0) return false;
        *slash = L'\0';
        DWORD parentAttrs = GetFileAttributesW(parent);
        if (parentAttrs == INVALID_FILE_ATTRIBUTES || !(parentAttrs & FILE_ATTRIBUTE_DIRECTORY)) return true;
        HANDLE parentHandle = CreateFileW(parent, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                          NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (parentHandle == INVALID_HANDLE_VALUE) return true;
        wchar_t finalParent[FL_MAX_EXTENDED_PATH];
        DWORD parentLength = GetFinalPathNameByHandleW(parentHandle, finalParent, FL_MAX_EXTENDED_PATH, FILE_NAME_NORMALIZED);
        CloseHandle(parentHandle);
        if (parentLength == 0 || parentLength >= FL_MAX_EXTENDED_PATH || parentLength + wcslen(suffix) >= FL_MAX_EXTENDED_PATH) return false;
        wcscpy_s(output, FL_MAX_EXTENDED_PATH, finalParent);
        wcscat_s(output, FL_MAX_EXTENDED_PATH, suffix);
        return true;
    }
    HANDLE handle = CreateFileW(output, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING,
                                (attrs & FILE_ATTRIBUTE_DIRECTORY) ? FILE_FLAG_BACKUP_SEMANTICS : 0, NULL);
    if (handle == INVALID_HANDLE_VALUE) return true;
    wchar_t finalPath[FL_MAX_EXTENDED_PATH];
    DWORD length = GetFinalPathNameByHandleW(handle, finalPath, FL_MAX_EXTENDED_PATH, FILE_NAME_NORMALIZED);
    CloseHandle(handle);
    if (length == 0 || length >= FL_MAX_EXTENDED_PATH) return false;
    wcscpy_s(output, FL_MAX_EXTENDED_PATH, finalPath);
    return true;
}

static bool IsPathInside(const wchar_t* root, const wchar_t* candidate)
{
    wchar_t rootPath[FL_MAX_EXTENDED_PATH], candidatePath[FL_MAX_EXTENDED_PATH];
    if (!CanonicalizePath(root, rootPath) || !CanonicalizePath(candidate, candidatePath)) return true;
    size_t rootLen = wcslen(rootPath);
    while (rootLen > 0 && (rootPath[rootLen - 1] == L'\\' || rootPath[rootLen - 1] == L'/')) rootLen--;
    return _wcsnicmp(rootPath, candidatePath, rootLen) == 0 &&
           (candidatePath[rootLen] == L'\0' || candidatePath[rootLen] == L'\\' || candidatePath[rootLen] == L'/');
}

static bool ParentDirectoryExists(const wchar_t* path)
{
    wchar_t parent[FL_MAX_EXTENDED_PATH];
    if (wcslen(path) >= FL_MAX_EXTENDED_PATH || wcscpy_s(parent, FL_MAX_EXTENDED_PATH, path) != 0) return false;
    wchar_t* slash = wcsrchr(parent, L'\\');
    if (!slash || slash == parent) return false;
    *slash = L'\0';
    /* CanonicalizePath() leaves a path directly under a volume root
     * (e.g. \\?\C:\name) unchanged (slash == parent + 6). Truncating it
     * here yields the bare drive prefix \\?\C:, which GetFileAttributesW
     * rejects with ERROR_INVALID_PARAMETER (87) even though the root is a
     * valid, accessible directory. Restore the trailing separator so the
     * volume root itself -- \\?\C:\ -- is probed. */
    if (slash == parent + 6) wcscat_s(parent, FL_MAX_EXTENDED_PATH, L"\\");
    DWORD attrs = GetFileAttributesW(parent);
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

int CliValidation_ValidateLockPaths(const wchar_t* source, const wchar_t* output)
{
    if (!source || !output || source[0] == L'\0' || output[0] == L'\0') { fprintf(stderr, "Source and output paths must not be empty.\n"); return FL_EXIT_INVALID_ARGUMENTS; }
    wchar_t sourceCanonical[FL_MAX_EXTENDED_PATH], outputCanonical[FL_MAX_EXTENDED_PATH];
    if (!CanonicalizePath(source, sourceCanonical)) { fprintf(stderr, "Source path is invalid or too long.\n"); return FL_EXIT_FILESYSTEM; }
    DWORD sourceAttrs = GetFileAttributesW(sourceCanonical);
    if (sourceAttrs == INVALID_FILE_ATTRIBUTES) { fprintf(stderr, "Source folder does not exist: %ls\n", source); return FL_EXIT_SOURCE_NOT_FOUND; }
    if (!(sourceAttrs & FILE_ATTRIBUTE_DIRECTORY)) { fprintf(stderr, "Source path is not a directory: %ls\n", source); return FL_EXIT_SOURCE_NOT_DIRECTORY; }
    HANDLE sourceHandle = CreateFileW(sourceCanonical, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (sourceHandle == INVALID_HANDLE_VALUE) { fprintf(stderr, "Source folder is not readable: %ls\n", source); return FL_EXIT_FILESYSTEM; }
    CloseHandle(sourceHandle);
    if (!HasFlkrExtension(output)) { fprintf(stderr, "Output path must use the .flkr extension.\n"); return FL_EXIT_INVALID_EXTENSION; }
    if (!CanonicalizePath(output, outputCanonical)) { fprintf(stderr, "Output path is invalid or too long.\n"); return FL_EXIT_FILESYSTEM; }
    if (!ParentDirectoryExists(outputCanonical)) { fprintf(stderr, "Output parent directory does not exist or is not accessible.\n"); return FL_EXIT_FILESYSTEM; }
    if (_wcsicmp(sourceCanonical, outputCanonical) == 0) { fprintf(stderr, "Source and output paths must be different.\n"); return FL_EXIT_PATH_CONFLICT; }
    if (IsPathInside(sourceCanonical, outputCanonical)) { fprintf(stderr, "Output container must not be inside the source folder.\n"); return FL_EXIT_PATH_CONFLICT; }
    if (GetFileAttributesW(outputCanonical) != INVALID_FILE_ATTRIBUTES) { fprintf(stderr, "Source folder already has the requested associated container; refusing duplicate lock.\n"); return FL_EXIT_DUPLICATE_OPERATION; }
    return FL_EXIT_SUCCESS;
}

int CliValidation_ValidateUnlockPaths(const wchar_t* container, const wchar_t* destination)
{
    if (!container || !destination || container[0] == L'\0' || destination[0] == L'\0') { fprintf(stderr, "Container and destination paths must not be empty.\n"); return FL_EXIT_INVALID_ARGUMENTS; }
    if (!HasFlkrExtension(container)) { fprintf(stderr, "Container path must use the .flkr extension.\n"); return FL_EXIT_INVALID_EXTENSION; }
    wchar_t containerCanonical[FL_MAX_EXTENDED_PATH], destinationCanonical[FL_MAX_EXTENDED_PATH];
    if (!CanonicalizePath(container, containerCanonical)) { fprintf(stderr, "Container path is invalid or too long.\n"); return FL_EXIT_FILESYSTEM; }
    DWORD containerAttrs = GetFileAttributesW(containerCanonical);
    if (containerAttrs == INVALID_FILE_ATTRIBUTES) { fprintf(stderr, "Container file does not exist: %ls\n", container); return FL_EXIT_SOURCE_NOT_FOUND; }
    if (containerAttrs & FILE_ATTRIBUTE_DIRECTORY) { fprintf(stderr, "Container path is a directory, not a .flkr file.\n"); return FL_EXIT_INVALID_ARGUMENTS; }
    if (!CanonicalizePath(destination, destinationCanonical)) { fprintf(stderr, "Destination path is invalid or too long.\n"); return FL_EXIT_FILESYSTEM; }
    if (!ParentDirectoryExists(destinationCanonical)) { fprintf(stderr, "Destination parent directory does not exist or is not accessible.\n"); return FL_EXIT_FILESYSTEM; }
    if (_wcsicmp(containerCanonical, destinationCanonical) == 0) { fprintf(stderr, "Container and destination paths must be different.\n"); return FL_EXIT_PATH_CONFLICT; }
    if (GetFileAttributesW(destinationCanonical) != INVALID_FILE_ATTRIBUTES) { fprintf(stderr, "Destination already exists; refusing to overwrite it.\n"); return FL_EXIT_DESTINATION_EXISTS; }
    return FL_EXIT_SUCCESS;
}
