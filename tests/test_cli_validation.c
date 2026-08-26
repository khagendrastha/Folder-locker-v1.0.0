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
    DeleteFileW(file); DeleteFileW(output); RemoveDirectoryW(source); RemoveDirectoryW(sameSource); RemoveDirectoryW(nested); RemoveDirectoryW(destination);
    *outRun = g_testsRun; *outPassed = g_testsPassed;
}
