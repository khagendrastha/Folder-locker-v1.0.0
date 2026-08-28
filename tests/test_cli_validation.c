#include <windows.h>
#include <stdio.h>
#include <wchar.h>
#include "../src/cli_validation.h"
#include "test_support.h"
#include "test_runner.h"

static int g_testsRun = 0;
static int g_testsPassed = 0;

void RunCliValidationTests(int* outRun, int* outPassed)
{
    printf("--- CLI validation tests ---\n");
    g_testsRun = 0; g_testsPassed = 0;
    wchar_t temp[MAX_PATH], source[MAX_PATH], sameSource[MAX_PATH], file[MAX_PATH], output[MAX_PATH], nested[MAX_PATH], nestedOutput[MAX_PATH], destination[MAX_PATH];
    DWORD length = GetTempPathW(MAX_PATH, temp);
    if (length == 0 || length >= MAX_PATH) {
        TEST_CHECK(false, "temporary directory is available for validation tests");
        *outRun = g_testsRun; *outPassed = g_testsPassed; return;
    }
    swprintf_s(source, MAX_PATH, L"%lsFolderLockerValidationSource.flkr", temp);
    swprintf_s(sameSource, MAX_PATH, L"%lsFolderLockerValidationSameSource.flkr", temp);
    swprintf_s(file, MAX_PATH, L"%lsFolderLockerValidationFile.txt", temp);
    swprintf_s(output, MAX_PATH, L"%lsFolderLockerValidationOutput.flkr", temp);
    swprintf_s(nested, MAX_PATH, L"%ls\\FolderLockerValidationNested", source);
    swprintf_s(nestedOutput, MAX_PATH, L"%ls\\DuplicateTest.flkr", nested);
    swprintf_s(destination, MAX_PATH, L"%lsFolderLockerValidationDestination", temp);
    DeleteFileW(file); DeleteFileW(output); RemoveDirectoryW(source); RemoveDirectoryW(sameSource); RemoveDirectoryW(nested); RemoveDirectoryW(destination);
    CreateDirectoryW(source, NULL);
    CreateDirectoryW(sameSource, NULL);
    CreateDirectoryW(nested, NULL);
    HANDLE handle = CreateFileW(file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
    TEST_CHECK(CliValidation_ValidateLockPaths(L"C:\\FolderLocker_Missing_Source_987654", output) == FL_EXIT_SOURCE_NOT_FOUND, "missing source is rejected");
    TEST_CHECK(CliValidation_ValidateLockPaths(file, output) == FL_EXIT_SOURCE_NOT_DIRECTORY, "file source is rejected");
    TEST_CHECK(CliValidation_ValidateLockPaths(source, L"bad-extension.bin") == FL_EXIT_INVALID_EXTENSION, "non-flkr output is rejected");
    TEST_CHECK(CliValidation_ValidateLockPaths(source, L"") == FL_EXIT_INVALID_ARGUMENTS, "empty output is rejected");
    TEST_CHECK(CliValidation_ValidateLockPaths(sameSource, sameSource) == FL_EXIT_PATH_CONFLICT, "identical source and output are rejected");
    TEST_CHECK(CliValidation_ValidateLockPaths(source, output) == FL_EXIT_SUCCESS, "sibling .flkr output is accepted");
    TEST_CHECK(CliValidation_ValidateLockPaths(source, nestedOutput) == FL_EXIT_PATH_CONFLICT, "nested output is rejected");
    handle = CreateFileW(output, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
    TEST_CHECK(CliValidation_ValidateLockPaths(source, output) == FL_EXIT_DUPLICATE_OPERATION, "existing output is rejected as a duplicate operation");
    TEST_CHECK(CliValidation_ValidateUnlockPaths(L"C:\\FolderLocker_Missing_Container_987654.flkr", destination) == FL_EXIT_SOURCE_NOT_FOUND, "missing container is rejected");
    TEST_CHECK(CliValidation_ValidateUnlockPaths(file, destination) == FL_EXIT_INVALID_EXTENSION, "invalid container extension is rejected");
    TEST_CHECK(CliValidation_ValidateUnlockPaths(output, destination) == FL_EXIT_SUCCESS, "valid container and new destination are accepted");
    CreateDirectoryW(destination, NULL);
    TEST_CHECK(CliValidation_ValidateUnlockPaths(output, destination) == FL_EXIT_DESTINATION_EXISTS, "existing restore destination is rejected");

    /* Drive-root regression: a source/container directly under a volume root
     * has a parent equal to the root itself (\\?\X:\). ParentDirectoryExists
     * must probe that root with the trailing separator restored (\\?\X:\),
     * exactly as CanonicalizePath() treats the slash == parent + 6 case. Use
     * disposable root-level fixtures only; names carry the process ID so they
     * can never collide with real user data. NOTE: Windows' default drive-root
     * ACL (Authenticated Users Modify is inherit-only) lets a standard user
     * create directories at the root but not files, so a real sibling .flkr
     * cannot be materialized at the root -- the regression here is that the
     * *parent* path (which is all validation must probe) is accepted. */
    {
        wchar_t root[4];
        wcsncpy_s(root, 4, temp, 3);   /* drive root e.g. L"C:\\" derived from temp */
        root[3] = L'\0';
        unsigned long pid = GetCurrentProcessId();
        wchar_t rootSrc[MAX_PATH], rootOut[MAX_PATH], rootNested[MAX_PATH], rootDst[MAX_PATH];
        swprintf_s(rootSrc, MAX_PATH, L"%lsFLKRootSrc%lu", root, pid);
        swprintf_s(rootOut, MAX_PATH, L"%lsFLKRootSrc%lu.flkr", root, pid);
        swprintf_s(rootNested, MAX_PATH, L"%lsFLKRootSrc%lu\\child.flkr", root, pid);
        swprintf_s(rootDst, MAX_PATH, L"%lsFLKRootDst%lu", root, pid);
        DeleteFileW(rootOut); RemoveDirectoryW(rootSrc); RemoveDirectoryW(rootDst);
        BOOL madeSrc = CreateDirectoryW(rootSrc, NULL);
        TEST_CHECK(madeSrc, "drive-root disposable source folder is created");
        if (madeSrc) {
            TEST_CHECK(CliValidation_ValidateLockPaths(rootSrc, rootOut) == FL_EXIT_SUCCESS, "lock folder directly under a drive root accepts the sibling .flkr output");
            TEST_CHECK(CliValidation_ValidateLockPaths(rootSrc, rootNested) == FL_EXIT_PATH_CONFLICT, "output inside a drive-root source is still rejected");
        }
        TEST_CHECK(CliValidation_ValidateUnlockPaths(output, rootDst) == FL_EXIT_SUCCESS, "unlock to a fresh destination directly under a drive root is accepted");
        TEST_CHECK(CreateDirectoryW(rootDst, NULL) != 0, "drive-root disposable destination folder is created");
        TEST_CHECK(CliValidation_ValidateUnlockPaths(output, rootDst) == FL_EXIT_DESTINATION_EXISTS, "existing destination at drive root is rejected");
        RemoveDirectoryW(rootDst); RemoveDirectoryW(rootSrc);
    }

    DeleteFileW(file); DeleteFileW(output); RemoveDirectoryW(source); RemoveDirectoryW(sameSource); RemoveDirectoryW(nested); RemoveDirectoryW(destination);
    *outRun = g_testsRun; *outPassed = g_testsPassed;
}
