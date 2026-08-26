/*
 * path_utils.c
 *
 * See path_utils.h for the contract and reasoning.
 */

#include "path_utils.h"
#include <windows.h>
#include <wchar.h>
#include "../logging/logger.h"

#define FL_EXTENDED_PREFIX L"\\\\?\\"
#define FL_EXTENDED_PREFIX_LEN 4

FileSystemStatus FileSystem_ToExtendedLengthPath(
    const wchar_t* inputPath,
    wchar_t* outputBuffer, size_t outputBufferChars)
{
    if (inputPath == NULL || outputBuffer == NULL || outputBufferChars == 0) {
        return FS_ERR_INVALID_ARG;
    }

    /* Already extended-length? Just copy it through -- GetFullPathNameW
     * would otherwise choke on the literal \\?\ prefix. */
    if (wcsncmp(inputPath, FL_EXTENDED_PREFIX, FL_EXTENDED_PREFIX_LEN) == 0) {
        if (wcslen(inputPath) >= outputBufferChars) {
            return FS_ERR_PATH_TOO_LONG;
        }
        wcscpy_s(outputBuffer, outputBufferChars, inputPath);
        return FS_OK;
    }

    /* Reject UNC paths outright for now -- see path_utils.h. Check this
     * after the extended-length form: \\?\C:\... begins with two
     * backslashes but is not a UNC path. */
    if (inputPath[0] == L'\\' && inputPath[1] == L'\\') {
        LOG_ERROR("FileSystem_ToExtendedLengthPath: UNC paths are not yet supported: %ls", inputPath);
        return FS_ERR_UNSUPPORTED_PATH;
    }

    /* Resolve to a fully qualified absolute path first -- this also
     * collapses "." and ".." components, which matters because the
     * \\?\ prefix form does not do this for us. */
    wchar_t fullPath[FL_MAX_EXTENDED_PATH];
    DWORD fullPathLen = GetFullPathNameW(inputPath, FL_MAX_EXTENDED_PATH, fullPath, NULL);
    if (fullPathLen == 0) {
        LOG_ERROR("FileSystem_ToExtendedLengthPath: GetFullPathNameW failed (GetLastError=%lu) for: %ls",
                  GetLastError(), inputPath);
        return FS_ERR_WINAPI;
    }
    if (fullPathLen >= FL_MAX_EXTENDED_PATH) {
        return FS_ERR_PATH_TOO_LONG;
    }

    size_t neededLen = FL_EXTENDED_PREFIX_LEN + wcslen(fullPath);
    if (neededLen >= outputBufferChars) {
        return FS_ERR_PATH_TOO_LONG;
    }

    wcscpy_s(outputBuffer, outputBufferChars, FL_EXTENDED_PREFIX);
    wcscat_s(outputBuffer, outputBufferChars, fullPath);

    return FS_OK;
}
