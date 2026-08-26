/*
 * test_filesystem.c
 *
 * Tests for the filesystem module. Unlike test_crypto.c and
 * test_password.c, NONE of this could be validated in the sandbox this
 * project was built in -- FindFirstFileW/WIN32_FIND_DATAW have no
 * Linux equivalent, and Windows' 2-byte wchar_t vs Linux's 4-byte
 * wchar_t means even a hypothetical POSIX stand-in wouldn't actually
 * exercise the real code path. This file is written to be as thorough
 * as it can be specifically BECAUSE of that -- it builds its own
 * temp-directory fixture (including a Unicode filename with a
 * surrogate pair), tests against it, and cleans up after itself.
 *
 * The reparse-point (symlink) test attempts to create a real test
 * symlink and gracefully SKIPS itself (not a [FAIL]) if that fails --
 * creating a symlink can require Developer Mode or elevation depending
 * on the machine, and that's an environment fact, not a bug in this
 * code.
 */

#include <windows.h>
#include <wchar.h>
#include <stdio.h>
#include <string.h>
#include <stdbool.h>
#include "../filesystem/filesystem_types.h"
#include "../filesystem/path_utils.h"
#include "../filesystem/traverse.h"
#include "test_support.h"
#include "test_runner.h"

static int g_testsRun = 0;
static int g_testsPassed = 0;

/* Test file contents -- expected sizes are computed via strlen() of
 * these same constants at assertion time, never hand-counted, for the
 * same reason test_crypto.c's KAT vectors were generated in Python
 * instead of hand-typed: removing a manual-counting step removes a
 * whole class of test bugs. */
#define CONTENT_FILE_A "Hello from file_a"
#define CONTENT_FILE_B "File B contents, a different length than file_a"
#define CONTENT_FILE_C "Deeply nested file C, two levels down"
#define CONTENT_UNICODE_FILE "unicode filename test content"

#define MAX_TEST_ENTRIES 64

typedef struct TestVisitorContext {
    int count;
    wchar_t relativePaths[MAX_TEST_ENTRIES][520];
    unsigned long long sizes[MAX_TEST_ENTRIES];
    bool isDirectory[MAX_TEST_ENTRIES];
} TestVisitorContext;

static void TestVisitor(const FileSystemEntry* entry, void* userContext)
{
    TestVisitorContext* ctx = (TestVisitorContext*)userContext;
    if (ctx->count >= MAX_TEST_ENTRIES) {
        return; /* fixture never gets this big; stay safe regardless */
    }
    wcscpy_s(ctx->relativePaths[ctx->count], 520, entry->relativePath);
    ctx->sizes[ctx->count] = entry->fileSizeBytes;
    ctx->isDirectory[ctx->count] = entry->isDirectory;
    ctx->count++;
}

static bool FoundEntry(const TestVisitorContext* ctx, const wchar_t* relativePath,
                        unsigned long long expectedSize, bool expectedIsDir)
{
    for (int i = 0; i < ctx->count; i++) {
        if (wcscmp(ctx->relativePaths[i], relativePath) == 0) {
            return ctx->sizes[i] == expectedSize && ctx->isDirectory[i] == expectedIsDir;
        }
    }
    return false;
}

/* Test-only recursive delete now lives in test_fs_helpers.h, shared
 * with test_service.c (it was originally local to this file; it moved
 * once a second consumer appeared). It mirrors traverse.c's own
 * reparse-point safety: a directory-type reparse point is removed as a
 * link, never followed into its target. The filesystem module
 * intentionally offers no "delete recursively" primitive of its own
 * (see DeveloperNotes.md). */
#include "test_fs_helpers.h"

static bool WriteTestFile(const wchar_t* path, const char* content)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    DWORD written = 0;
    BOOL ok = WriteFile(h, content, (DWORD)strlen(content), &written, NULL);
    CloseHandle(h);
    return ok && written == strlen(content);
}

static bool BuildFixture(wchar_t* outRootPath, size_t outRootPathChars)
{
    wchar_t tempPath[MAX_PATH];
    DWORD tempLen = GetTempPathW(MAX_PATH, tempPath);
    if (tempLen == 0 || tempLen >= MAX_PATH) {
        return false;
    }

    swprintf_s(outRootPath, outRootPathChars, L"%lsFolderLockerFSTest", tempPath);

    /* Clean up any leftovers from a previous interrupted run first. */
    TestSupport_RecursiveDelete(outRootPath);

    if (!CreateDirectoryW(outRootPath, NULL)) {
        return false;
    }

    wchar_t path[1040];

    swprintf_s(path, 1040, L"%ls\\file_a.txt", outRootPath);
    if (!WriteTestFile(path, CONTENT_FILE_A)) return false;

    swprintf_s(path, 1040, L"%ls\\subdir1", outRootPath);
    if (!CreateDirectoryW(path, NULL)) return false;

    swprintf_s(path, 1040, L"%ls\\subdir1\\file_b.txt", outRootPath);
    if (!WriteTestFile(path, CONTENT_FILE_B)) return false;

    swprintf_s(path, 1040, L"%ls\\subdir1\\nested", outRootPath);
    if (!CreateDirectoryW(path, NULL)) return false;

    swprintf_s(path, 1040, L"%ls\\subdir1\\nested\\file_c.txt", outRootPath);
    if (!WriteTestFile(path, CONTENT_FILE_C)) return false;

    swprintf_s(path, 1040, L"%ls\\empty_subdir", outRootPath);
    if (!CreateDirectoryW(path, NULL)) return false;

    /* A filename containing a non-BMP character (U+1F4C1, a folder
     * emoji) -- MSVC encodes this as a UTF-16 surrogate pair in a wide
     * string literal, genuinely exercising wide-char correctness
     * beyond the Basic Multilingual Plane, not just accented letters. */
    swprintf_s(path, 1040, L"%ls\\file_\U0001F4C1_emoji.txt", outRootPath);
    if (!WriteTestFile(path, CONTENT_UNICODE_FILE)) return false;

    return true;
}

static void Test_TraverseFolder_FindsAllFiles(const wchar_t* fixtureRoot)
{
    printf("TraverseFolder_FindsAllFiles:\n");

    TestVisitorContext ctx;
    memset(&ctx, 0, sizeof(ctx));
    size_t skipped = 0;

    FileSystemStatus status = FileSystem_TraverseFolder(fixtureRoot, TestVisitor, &ctx, &skipped);

    TEST_CHECK(status == FS_OK, "traversal of the fixture directory succeeds");
    TEST_CHECK(FoundEntry(&ctx, L"file_a.txt", strlen(CONTENT_FILE_A), false),
               "top-level file is found with the correct size");
    TEST_CHECK(FoundEntry(&ctx, L"subdir1\\file_b.txt", strlen(CONTENT_FILE_B), false),
               "file one level deep is found with the correct relative path and size");
    TEST_CHECK(FoundEntry(&ctx, L"subdir1\\nested\\file_c.txt", strlen(CONTENT_FILE_C), false),
               "file two levels deep is found (recursion works beyond one level)");
}

static void Test_TraverseFolder_ReportsEmptyDirectory(const wchar_t* fixtureRoot)
{
    printf("TraverseFolder_ReportsEmptyDirectory:\n");

    TestVisitorContext ctx;
    memset(&ctx, 0, sizeof(ctx));
    FileSystem_TraverseFolder(fixtureRoot, TestVisitor, &ctx, NULL);

    TEST_CHECK(FoundEntry(&ctx, L"empty_subdir", 0, true),
               "a genuinely empty subdirectory is reported as an empty-directory entry");
}

static void Test_TraverseFolder_HandlesUnicodeFilenames(const wchar_t* fixtureRoot)
{
    printf("TraverseFolder_HandlesUnicodeFilenames:\n");

    TestVisitorContext ctx;
    memset(&ctx, 0, sizeof(ctx));
    FileSystem_TraverseFolder(fixtureRoot, TestVisitor, &ctx, NULL);

    wchar_t expectedName[64];
    swprintf_s(expectedName, 64, L"file_\U0001F4C1_emoji.txt");

    TEST_CHECK(FoundEntry(&ctx, expectedName, strlen(CONTENT_UNICODE_FILE), false),
               "a filename containing a non-BMP Unicode character (surrogate pair) is handled correctly");
}

static void Test_TraverseFolder_RejectsMissingRoot(void)
{
    printf("TraverseFolder_RejectsMissingRoot:\n");

    TestVisitorContext ctx;
    memset(&ctx, 0, sizeof(ctx));

    FileSystemStatus status = FileSystem_TraverseFolder(
        L"C:\\ThisPathDefinitelyDoesNotExist_FolderLockerTest_12345", TestVisitor, &ctx, NULL);

    TEST_CHECK(status == FS_ERR_NOT_FOUND, "traversing a nonexistent path returns FS_ERR_NOT_FOUND");
}

static void Test_TraverseFolder_RejectsFileAsRoot(const wchar_t* fixtureRoot)
{
    printf("TraverseFolder_RejectsFileAsRoot:\n");

    wchar_t filePath[1040];
    swprintf_s(filePath, 1040, L"%ls\\file_a.txt", fixtureRoot);

    TestVisitorContext ctx;
    memset(&ctx, 0, sizeof(ctx));

    FileSystemStatus status = FileSystem_TraverseFolder(filePath, TestVisitor, &ctx, NULL);

    TEST_CHECK(status == FS_ERR_NOT_A_DIRECTORY,
               "traversing a path that is a file, not a directory, is rejected");
}

static void Test_TraverseFolder_EmptyRootReportsItself(void)
{
    printf("TraverseFolder_EmptyRootReportsItself:\n");

    wchar_t tempPath[MAX_PATH];
    GetTempPathW(MAX_PATH, tempPath);

    wchar_t emptyRoot[1040];
    swprintf_s(emptyRoot, 1040, L"%lsFolderLockerFSTest_EmptyRoot", tempPath);

    TestSupport_RecursiveDelete(emptyRoot);
    CreateDirectoryW(emptyRoot, NULL);

    TestVisitorContext ctx;
    memset(&ctx, 0, sizeof(ctx));

    FileSystemStatus status = FileSystem_TraverseFolder(emptyRoot, TestVisitor, &ctx, NULL);

    TEST_CHECK(status == FS_OK, "traversing a wholly empty root succeeds");
    TEST_CHECK(ctx.count == 1 && ctx.isDirectory[0] && wcscmp(ctx.relativePaths[0], L"") == 0,
               "an entirely empty root folder is reported once, as itself, with an empty relative path");

    TestSupport_RecursiveDelete(emptyRoot);
}

static void Test_ReparsePointsAreSkipped(const wchar_t* fixtureRoot)
{
    printf("ReparsePointsAreSkipped:\n");

    wchar_t linkPath[1040];
    swprintf_s(linkPath, 1040, L"%ls\\link_to_subdir1", fixtureRoot);
    wchar_t targetPath[1040];
    swprintf_s(targetPath, 1040, L"%ls\\subdir1", fixtureRoot);

    BOOL created = CreateSymbolicLinkW(linkPath, targetPath, SYMBOLIC_LINK_FLAG_DIRECTORY);
    if (!created) {
        printf("  [SKIP] could not create a test symlink (GetLastError=%lu) -- this usually means "
               "Developer Mode is off and the process isn't elevated. Skipping this specific check "
               "rather than failing the suite for an environment limitation, not a code bug.\n",
               GetLastError());
        return;
    }

    TestVisitorContext ctx;
    memset(&ctx, 0, sizeof(ctx));
    size_t skipped = 0;
    size_t reparsePoints = 0;
    FileSystem_TraverseFolderEx(fixtureRoot, TestVisitor, &ctx, &skipped, &reparsePoints);

    bool linkWasVisited = false;
    for (int i = 0; i < ctx.count; i++) {
        if (wcsstr(ctx.relativePaths[i], L"link_to_subdir1") != NULL) {
            linkWasVisited = true;
        }
    }

    TEST_CHECK(!linkWasVisited, "a symlinked directory is never visited or recursed into");
    TEST_CHECK(skipped >= 1, "the symlink is counted in the skipped-entries total");
    TEST_CHECK(reparsePoints >= 1, "the symlink is identified separately as a reparse point");

    RemoveDirectoryW(linkPath); /* remove the link itself, not its target */
}

static void Test_JunctionsAreSkipped(const wchar_t* fixtureRoot)
{
    printf("JunctionsAreSkipped:\n");

    /* Unlike symlinks, junctions (NTFS mount points) can be created
     * without elevation or Developer Mode on any NTFS volume -- so
     * this is the deterministic reparse-point coverage the symlink
     * test above can only attempt conditionally. */
    wchar_t linkPath[1040];
    swprintf_s(linkPath, 1040, L"%ls\\junction_to_subdir1", fixtureRoot);
    wchar_t targetPath[1040];
    swprintf_s(targetPath, 1040, L"%ls\\subdir1", fixtureRoot);

    if (!TestSupport_CreateDirectoryJunction(linkPath, targetPath)) {
        printf("  [SKIP] could not create a test junction (GetLastError=%lu) -- "
               "the volume may not be NTFS. Environment limitation, not a code bug.\n",
               GetLastError());
        return;
    }

    TestVisitorContext ctx;
    memset(&ctx, 0, sizeof(ctx));
    size_t skipped = 0;
    size_t reparsePoints = 0;
    FileSystem_TraverseFolderEx(fixtureRoot, TestVisitor, &ctx, &skipped, &reparsePoints);

    bool linkWasVisited = false;
    for (int i = 0; i < ctx.count; i++) {
        if (wcsstr(ctx.relativePaths[i], L"junction_to_subdir1") != NULL) {
            linkWasVisited = true;
        }
    }

    TEST_CHECK(!linkWasVisited, "a directory junction is never visited or recursed into");
    TEST_CHECK(skipped >= 1, "the junction is counted in the skipped-entries total");
    TEST_CHECK(reparsePoints >= 1, "the junction is identified separately as a reparse point");

    RemoveDirectoryW(linkPath); /* remove the junction itself, not its target */
}

static void Test_PathUtils_ExtendedLengthConversion(void)
{
    printf("PathUtils_ExtendedLengthConversion:\n");

    wchar_t output[FL_MAX_EXTENDED_PATH];

    FileSystemStatus status = FileSystem_ToExtendedLengthPath(L"C:\\Windows", output, FL_MAX_EXTENDED_PATH);
    TEST_CHECK(status == FS_OK, "converting a simple absolute path succeeds");
    TEST_CHECK(wcsncmp(output, L"\\\\?\\", 4) == 0, "the result carries the \\\\?\\ extended-length prefix");
    TEST_CHECK(wcsstr(output, L"C:\\Windows") != NULL, "the original path is preserved after the prefix");

    FileSystemStatus uncStatus = FileSystem_ToExtendedLengthPath(
        L"\\\\server\\share\\file.txt", output, FL_MAX_EXTENDED_PATH);
    TEST_CHECK(uncStatus == FS_ERR_UNSUPPORTED_PATH, "a UNC path is correctly rejected as not yet supported");
}

void RunFilesystemTests(int* outRun, int* outPassed)
{
    printf("--- Filesystem module tests ---\n");

    g_testsRun = 0;
    g_testsPassed = 0;

    wchar_t fixtureRoot[1040];
    if (!BuildFixture(fixtureRoot, 1040)) {
        printf("  [FAIL] could not build the test fixture directory -- aborting filesystem tests\n");
        g_testsRun = 1;
        g_testsPassed = 0;
        *outRun = g_testsRun;
        *outPassed = g_testsPassed;
        return;
    }

    Test_TraverseFolder_FindsAllFiles(fixtureRoot);
    Test_TraverseFolder_ReportsEmptyDirectory(fixtureRoot);
    Test_TraverseFolder_HandlesUnicodeFilenames(fixtureRoot);
    Test_TraverseFolder_RejectsMissingRoot();
    Test_TraverseFolder_RejectsFileAsRoot(fixtureRoot);
    Test_TraverseFolder_EmptyRootReportsItself();
    Test_ReparsePointsAreSkipped(fixtureRoot);
    Test_JunctionsAreSkipped(fixtureRoot);
    Test_PathUtils_ExtendedLengthConversion();

    TestSupport_RecursiveDelete(fixtureRoot);

    *outRun = g_testsRun;
    *outPassed = g_testsPassed;
}
