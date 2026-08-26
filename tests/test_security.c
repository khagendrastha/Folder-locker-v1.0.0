/*
 * test_security.c
 *
 * Module 14: security-contract tests. Two layers:
 *
 * 1. Unit coverage of the secure-deletion primitives
 *    (filesystem/secure_delete.{c,h}) and the stale-artifact sweeps
 *    (src/app_service.c): best-effort wipe-then-unlink behavior,
 *    fail-closed semantics when a file cannot be opened for wiping,
 *    read-only attribute handling, ReFS-detection consistency with the
 *    OS's own answer, strict pattern/age gating of the orphan sweeps,
 *    and scope isolation (one container's artifacts never match
 *    another's).
 *
 * 2. Service-level guarantees: a failed unlock leaves no staging tree
 *    behind, a failed password change leaves the original container
 *    byte-identical with no plaintext temps left over, and the logger
 *    never records password material (spot-check against the suite log
 *    after an operation that used a distinctive marker password).
 *
 * What these tests deliberately do NOT claim: they cannot prove that a
 * wiped file is unrecoverable at the media level -- that is exactly the
 * limitation docs/Security.md discloses. The APPLICATION guarantee
 * under test is "overwrite is attempted before unlink, failures are
 * fatal to the destructive operation, and success is never reported
 * for a deletion that did not happen".
 *
 * Fixtures live in %TEMP%\FolderLockerSecurityTest and are removed at
 * the end. Deterministic patterns only; no timing assumptions beyond
 * explicit last-write-time backdating via SetFileTime.
 */

#include <windows.h>
#include <winioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <stdbool.h>
#include "../src/app_service.h"
#include "../filesystem/secure_delete.h"
#include "../config/config.h"
#include "../container/container_format.h"
#include "../crypto/crypto_types.h"
#include "test_support.h"
#include "test_fs_helpers.h"
#include "test_runner.h"

static int g_testsRun = 0;
static int g_testsPassed = 0;

/* Passwords here are public fixtures, never secrets. */
#define PW_MARKER  "m14-secret-marker-ZQ7X"
#define PW_GOOD2   "m14-security-password-2"

static wchar_t g_secRoot[1040];

#define WIPE_PATTERN_SIZE (1024u * 1024u)

static void FillPattern(unsigned char* buffer, size_t length)
{
    unsigned int state = 0xC0FFEE42u;
    for (size_t i = 0; i < length; i++) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        buffer[i] = (unsigned char)(state & 0xFFu);
    }
}

/* Backdates the last-write time of a file OR directory by `seconds`. */
static bool BackdateLastWrite(const wchar_t* path, unsigned long long seconds)
{
    HANDLE h = CreateFileW(path, FILE_WRITE_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (h == INVALID_HANDLE_VALUE) return false;
    FILETIME now;
    GetSystemTimeAsFileTime(&now);
    ULARGE_INTEGER adjusted = { now.dwLowDateTime, now.dwHighDateTime };
    adjusted.QuadPart -= seconds * 10000000ull;
    FILETIME past = { adjusted.LowPart, adjusted.HighPart };
    BOOL ok = SetFileTime(h, NULL, NULL, &past);
    CloseHandle(h);
    return ok != FALSE;
}

static bool WritePatternFile(const wchar_t* path, size_t size)
{
    static unsigned char pattern[WIPE_PATTERN_SIZE];
    FillPattern(pattern, size);
    return TestSupport_WriteFileBytes(path, pattern, size);
}

/* Counts entries (non-recursive) whose names start with `.fldlstage-`
 * AND are directories AND carry the full 16-hex shape -- i.e. anything
 * the sweep could conceivably act on, fresh or stale. */
static int CountStagingDirs(const wchar_t* parent)
{
    wchar_t pattern[1040];
    swprintf_s(pattern, 1040, L"%ls\\*", parent);
    WIN32_FIND_DATAW data;
    HANDLE find = FindFirstFileW(pattern, &data);
    if (find == INVALID_HANDLE_VALUE) return 0;
    int count = 0;
    do {
        if (wcscmp(data.cFileName, L".") == 0 || wcscmp(data.cFileName, L"..") == 0) continue;
        if (!(data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (wcsncmp(data.cFileName, L".fldlstage-", 11) != 0) continue;
        if (wcslen(data.cFileName) != 27) continue;
        count++;
    } while (FindNextFileW(find, &data));
    FindClose(find);
    return count;
}

static bool DirContainsFileNamed(const wchar_t* parent, const wchar_t* name)
{
    wchar_t path[1200];
    swprintf_s(path, 1200, L"%ls\\%ls", parent, name);
    DWORD attrs = GetFileAttributesW(path);
    return attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_DIRECTORY);
}

/* MSVC has no memmem; a tiny forward search is all the leak check needs. */
static const void* SearchBytes(const void* haystack, size_t haystackLen,
                               const void* needle, size_t needleLen)
{
    const unsigned char* h = (const unsigned char*)haystack;
    const unsigned char* n = (const unsigned char*)needle;
    if (needleLen == 0 || haystackLen < needleLen) return NULL;
    for (size_t i = 0; i + needleLen <= haystackLen; i++) {
        if (memcmp(h + i, n, needleLen) == 0) return h + i;
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Secure-delete primitives                                            */
/* ------------------------------------------------------------------ */

static void Test_SecureDeleteBasics(void)
{
    printf("Security_SecureDelete_Basics:\n");

    wchar_t path[1200];
    swprintf_s(path, 1200, L"%ls\\wipe_me.bin", g_secRoot);
    TEST_CHECK(WritePatternFile(path, WIPE_PATTERN_SIZE), "pattern file created");
    TEST_CHECK(FileSystem_SecureDeleteFile(path) == FS_OK, "1 MiB file wipes and unlinks");
    TEST_CHECK(!TestSupport_FileExists(path), "wiped file is gone from the directory");

    wchar_t zeroPath[1200];
    swprintf_s(zeroPath, 1200, L"%ls\\zero_len.bin", g_secRoot);
    TEST_CHECK(TestSupport_WriteFileBytes(zeroPath, NULL, 0), "zero-length file created");
    TEST_CHECK(FileSystem_SecureDeleteFile(zeroPath) == FS_OK, "zero-length file deletes cleanly");
    TEST_CHECK(!TestSupport_FileExists(zeroPath), "zero-length file is gone");

    wchar_t missing[1200];
    swprintf_s(missing, 1200, L"%ls\\no_such_file.bin", g_secRoot);
    TEST_CHECK(FileSystem_SecureDeleteFile(missing) == FS_ERR_NOT_FOUND, "missing path reports NOT_FOUND");

    wchar_t dirPath[1200];
    swprintf_s(dirPath, 1200, L"%ls\\a_directory", g_secRoot);
    CreateDirectoryW(dirPath, NULL);
    TEST_CHECK(FileSystem_SecureDeleteFile(dirPath) == FS_ERR_INVALID_ARG,
               "directories are rejected (nothing to wipe)");
    RemoveDirectoryW(dirPath);

    TEST_CHECK(FileSystem_SecureDeleteFile(NULL) == FS_ERR_INVALID_ARG, "NULL path rejected");
    TEST_CHECK(FileSystem_SecureDeleteFile(L"") == FS_ERR_INVALID_ARG, "empty path rejected");
}

static void Test_SecureDeleteFailClosed(void)
{
    printf("Security_SecureDelete_FailClosed:\n");

    wchar_t path[1200];
    swprintf_s(path, 1200, L"%ls\\blocked.bin", g_secRoot);
    const size_t SIZE = 64 * 1024;
    static unsigned char original[64 * 1024];
    FillPattern(original, SIZE);
    TEST_CHECK(TestSupport_WriteFileBytes(path, original, SIZE), "victim file created");

    /* Hold the file open WITHOUT write sharing: the exclusive open the
     * wiper needs must fail. */
    HANDLE blocker = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL,
                                 OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    TEST_CHECK(blocker != INVALID_HANDLE_VALUE, "blocking handle acquired");

    FileSystemStatus status = FileSystem_SecureDeleteFile(path);
    TEST_CHECK(status != FS_OK, "secure delete FAILS while another handle blocks the file");
    CloseHandle(blocker);

    TEST_CHECK(TestSupport_FileExists(path), "fail-closed: the blocked file still exists");
    unsigned char* bytes = NULL; size_t length = 0;
    TEST_CHECK(TestSupport_ReadWholeFile(path, &bytes, &length) && length == SIZE &&
               memcmp(bytes, original, SIZE) == 0,
               "fail-closed: content is byte-intact (no partial wipe reported as done)");
    free(bytes);
    TEST_CHECK(FileSystem_SecureDeleteFile(path) == FS_OK, "file deletes once unblocked");
}

static void Test_SecureDeleteReadOnly(void)
{
    printf("Security_SecureDelete_ReadOnly:\n");

    wchar_t path[1200];
    swprintf_s(path, 1200, L"%ls\\readonly.bin", g_secRoot);
    TEST_CHECK(TestSupport_WriteFileBytes(path, (const unsigned char*)"ro", 2), "read-only victim created");
    TEST_CHECK(SetFileAttributesW(path, FILE_ATTRIBUTE_READONLY) != 0, "READONLY attribute set");
    TEST_CHECK(FileSystem_SecureDeleteFile(path) == FS_OK, "read-only attribute cleared and file deleted");
    TEST_CHECK(!TestSupport_FileExists(path), "read-only victim is gone");
}

static void Test_VolumeGateConsistency(void)
{
    printf("Security_VolumeGate_Consistency:\n");

    /* The gate must agree with the volume information Windows itself
     * reports for the test drive, whatever filesystem that is. */
    wchar_t volume[MAX_PATH];
    BOOL resolved = GetVolumePathNameW(g_secRoot, volume, MAX_PATH);
    TEST_CHECK(resolved, "volume mount point resolves");
    wchar_t fsName[64];
    BOOL queried = resolved && GetVolumeInformationW(volume, NULL, 0, NULL, NULL, NULL,
                                                     fsName, 64);
    TEST_CHECK(queried, "volume filesystem name queried");
    if (resolved && queried) {
        bool expectedRefs = _wcsicmp(fsName, L"ReFS") == 0;
        TEST_CHECK(FileSystem_VolumeDefeatsOverwrite(g_secRoot) == expectedRefs,
                   expectedRefs ? "gate flags this ReFS volume as copy-on-write"
                                : "gate treats this non-ReFS volume as best-effort eligible");
    }
    TEST_CHECK(!FileSystem_VolumeDefeatsOverwrite(NULL), "NULL path -> not flagged (best effort proceeds)");
    TEST_CHECK(!FileSystem_VolumeDefeatsOverwrite(L""), "empty path -> not flagged");
}

/* ------------------------------------------------------------------ */
/* Stale-artifact sweeps                                               */
/* ------------------------------------------------------------------ */

static void Test_StaleStagingSweep(void)
{
    printf("Security_Sweep_StagingDirs:\n");

    wchar_t parent[1200], anchor[1300], child[1400];
    swprintf_s(parent, 1200, L"%ls\\sweep_stage", g_secRoot);
    CreateDirectoryW(parent, NULL);
    swprintf_s(anchor, 1300, L"%ls\\anchor.flkr", parent);
    TestSupport_WriteFileBytes(anchor, (const unsigned char*)"anchor", 6);

    /* Stale, well-formed staging directory containing plaintext. */
    wchar_t stale[1400];
    swprintf_s(stale, 1400, L"%ls\\.fldlstage-0011223344556677", parent);
    TEST_CHECK(CreateDirectoryW(stale, NULL) != 0, "stale staging fixture created");
    swprintf_s(child, 1400, L"%ls\\decrypted_secret.txt", stale);
    TEST_CHECK(TestSupport_WriteFileBytes(child, (const unsigned char*)"PLAINTEXT", 9),
               "plaintext inside stale staging fixture");
    TEST_CHECK(BackdateLastWrite(stale, 7200), "stale staging backdated 2h");

    /* Fresh, well-formed staging directory (simulates a concurrent run). */
    wchar_t fresh[1400];
    swprintf_s(fresh, 1400, L"%ls\\.fldlstage-fedcba9876543210", parent);
    TEST_CHECK(CreateDirectoryW(fresh, NULL) != 0, "fresh staging fixture created");
    swprintf_s(child, 1400, L"%ls\\live.txt", fresh);
    TestSupport_WriteFileBytes(child, (const unsigned char*)"LIVE", 4);

    /* Malformed look-alikes must NEVER match. */
    wchar_t malformedA[1400], malformedB[1400], malformedC[1400], unrelated[1400];
    swprintf_s(malformedA, 1400, L"%ls\\.fldlstage-short", parent);            CreateDirectoryW(malformedA, NULL);
    swprintf_s(malformedB, 1400, L"%ls\\.fldlstage-zz11223344556677", parent); CreateDirectoryW(malformedB, NULL);
    swprintf_s(malformedC, 1400, L"%ls\\.fldlstage-00112233445566778", parent);CreateDirectoryW(malformedC, NULL);
    swprintf_s(unrelated, 1400, L"%ls\\mydata", parent);                       CreateDirectoryW(unrelated, NULL);
    TEST_CHECK(BackdateLastWrite(unrelated, 7200), "unrelated user directory backdated");

    /* stale + fresh + zz-prefixed look-alike carry the 27-char shape that
     * CountStagingDirs tracks; "short" and the 17-hex name do not. */
    TEST_CHECK(CountStagingDirs(parent) == 3, "precondition: three shape-matching staging directories exist");

    int removed = FolderLockerService_CleanupStaleStaging(anchor);
    TEST_CHECK(removed == 1, "exactly one artifact removed (the stale, well-formed one)");
    TEST_CHECK(!TestSupport_FileExists(stale), "stale staging tree removed including its plaintext");
    TEST_CHECK(TestSupport_FileExists(fresh), "fresh staging directory untouched");
    TEST_CHECK(DirContainsFileNamed(fresh, L"live.txt"), "fresh staging contents untouched");
    TEST_CHECK(TestSupport_FileExists(malformedA) && TestSupport_FileExists(malformedB) &&
               TestSupport_FileExists(malformedC),
               "malformed look-alike names ignored");
    TEST_CHECK(TestSupport_FileExists(unrelated), "user's own backdated directory untouched");
}

static void Test_StaleChangeTempSweep(void)
{
    printf("Security_Sweep_ChangeTemps:\n");

    wchar_t parent[1200], container[1300];
    swprintf_s(parent, 1200, L"%ls\\sweep_change", g_secRoot);
    CreateDirectoryW(parent, NULL);
    swprintf_s(container, 1300, L"%ls\\vault.flkr", parent);
    TestSupport_WriteFileBytes(container, (const unsigned char*)"CT", 2);

    wchar_t staleNew[1400], stalePart[1400], freshPart[1400], shortPart[1400],
            otherNew[1400], hexPart[1400];
    swprintf_s(staleNew,  1400, L"%ls\\vault.flkr.new", parent);
    swprintf_s(stalePart, 1400, L"%ls\\vault.flkr.part-deadbeef.tmp", parent);
    swprintf_s(freshPart, 1400, L"%ls\\vault.flkr.part-cafebabe.tmp", parent);
    swprintf_s(shortPart, 1400, L"%ls\\vault.flkr.part-short.tmp", parent);
    swprintf_s(otherNew,  1400, L"%ls\\other.flkr.new", parent);
    swprintf_s(hexPart,   1400, L"%ls\\vault.flkr.part-zzzzbeef.tmp", parent);

    TEST_CHECK(TestSupport_WriteFileBytes(staleNew, (const unsigned char*)"OLDCT", 5) &&
               BackdateLastWrite(staleNew, 7200), "stale .new fixture backdated");
    TEST_CHECK(TestSupport_WriteFileBytes(stalePart, (const unsigned char*)"PLAINTEXT", 9) &&
               BackdateLastWrite(stalePart, 7200), "stale .part fixture (plaintext) backdated");
    TEST_CHECK(TestSupport_WriteFileBytes(freshPart, (const unsigned char*)"LIVE", 4), "fresh .part fixture");
    TEST_CHECK(TestSupport_WriteFileBytes(shortPart, (const unsigned char*)"X", 1), "malformed .part name fixture");
    TEST_CHECK(TestSupport_WriteFileBytes(otherNew, (const unsigned char*)"OTHER", 5) &&
               BackdateLastWrite(otherNew, 7200), "other container's .new fixture backdated");
    TEST_CHECK(TestSupport_WriteFileBytes(hexPart, (const unsigned char*)"X", 1), "non-hex .part fixture");

    int removed = FolderLockerService_CleanupStaleChangeTemps(container);
    TEST_CHECK(removed == 2, "exactly two artifacts removed (.new + .part of THIS container)");
    TEST_CHECK(!TestSupport_FileExists(staleNew), "stale .new removed");
    TEST_CHECK(!TestSupport_FileExists(stalePart), "stale plaintext .part wiped and removed");
    TEST_CHECK(TestSupport_FileExists(freshPart), "fresh .part untouched (concurrent-change safety)");
    TEST_CHECK(TestSupport_FileExists(shortPart), "malformed .part name untouched");
    TEST_CHECK(TestSupport_FileExists(otherNew), "another container's .new untouched (scope isolation)");
    TEST_CHECK(TestSupport_FileExists(hexPart), "non-hex .part name untouched");
}

/* ------------------------------------------------------------------ */
/* Service-level guarantees                                            */
/* ------------------------------------------------------------------ */

static FolderLockerConfig FastConfig(unsigned int iterations, unsigned int chunkSize)
{
    FolderLockerConfig config;
    Config_SetDefaults(&config);
    config.pbkdf2Iterations = iterations;
    config.chunkSize = chunkSize;
    return config;
}

static bool MakeMiniTree(const wchar_t* dir)
{
    wchar_t p[1200], q[1200];
    if (!CreateDirectoryW(dir, NULL)) return false;
    swprintf_s(p, 1200, L"%ls\\a.txt", dir);
    if (!TestSupport_WriteFileBytes(p, (const unsigned char*)"alpha-security-fixture", 22)) return false;
    swprintf_s(q, 1200, L"%ls\\sub", dir);
    if (!CreateDirectoryW(q, NULL)) return false;
    swprintf_s(p, 1200, L"%ls\\b.txt", q);
    return TestSupport_WriteFileBytes(p, (const unsigned char*)"beta-security-fixture", 21);
}

static void Test_UnlockFailureLeavesNoStagingOrphans(void)
{
    printf("Security_UnlockFailure_NoStagingOrphans:\n");

    wchar_t source[1200], container[1300], destination[1300];
    swprintf_s(source, 1200, L"%ls\\svc_src", g_secRoot);
    swprintf_s(container, 1300, L"%ls\\svc_vault.flkr", g_secRoot);
    swprintf_s(destination, 1300, L"%ls\\svc_restore", g_secRoot);
    DeleteFileW(container);
    TEST_CHECK(MakeMiniTree(source), "mini source tree built");

    FolderLockerConfig config = FastConfig(10000u, 4096u);
    FolderLockerServiceOptions options;
    memset(&options, 0, sizeof(options));
    options.config = &config;
    char password[64];
    strcpy_s(password, sizeof(password), PW_GOOD2);
    TEST_CHECK(FolderLockerService_Lock(source, container, false, password, sizeof(password), &options)
               == FL_EXIT_SUCCESS, "setup lock succeeds");

    /* Corrupt the tail (payload region; header/TOC stay parseable) so
     * extraction fails mid-staging and the rollback path runs. */
    LARGE_INTEGER size; size.QuadPart = 0;
    HANDLE probe = CreateFileW(container, GENERIC_READ, FILE_SHARE_READ, NULL,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    TEST_CHECK(probe != INVALID_HANDLE_VALUE && GetFileSizeEx(probe, &size), "container sized");
    if (probe != INVALID_HANDLE_VALUE) CloseHandle(probe);
    TEST_CHECK(size.QuadPart > 200, "container large enough to corrupt safely");
    TEST_CHECK(TestSupport_FlipByte(container, (unsigned long long)size.QuadPart - 50),
               "payload byte flipped");

    strcpy_s(password, sizeof(password), PW_GOOD2);
    int result = FolderLockerService_Unlock(container, destination, password, sizeof(password), &options);
    TEST_CHECK(result == FL_EXIT_INTEGRITY, "corrupted payload fails integrity");
    TEST_CHECK(!TestSupport_FileExists(destination), "no partial destination was created");
    TEST_CHECK(CountStagingDirs(g_secRoot) == 0, "rollback left zero staging trees behind");
}

static void Test_ChangePasswordFailureOriginalIntactNoTemps(void)
{
    printf("Security_ChangeFailure_IntactAndClean:\n");

    wchar_t source[1200], container[1300], snapshot[1300];
    swprintf_s(source, 1200, L"%ls\\chg_src", g_secRoot);
    swprintf_s(container, 1300, L"%ls\\chg_vault.flkr", g_secRoot);
    swprintf_s(snapshot, 1300, L"%ls\\chg_snapshot.bin", g_secRoot);
    DeleteFileW(container);
    TEST_CHECK(MakeMiniTree(source), "change-test source built");

    FolderLockerConfig config = FastConfig(10000u, 4096u);
    FolderLockerServiceOptions options;
    memset(&options, 0, sizeof(options));
    options.config = &config;
    char oldPassword[64], newPassword[64];
    strcpy_s(oldPassword, sizeof(oldPassword), PW_GOOD2);
    TEST_CHECK(FolderLockerService_Lock(source, container, false, oldPassword, sizeof(oldPassword), &options)
               == FL_EXIT_SUCCESS, "setup lock for change test");

    DeleteFileW(snapshot);

    LARGE_INTEGER size; size.QuadPart = 0;
    HANDLE probe = CreateFileW(container, GENERIC_READ, FILE_SHARE_READ, NULL,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    TEST_CHECK(probe != INVALID_HANDLE_VALUE && GetFileSizeEx(probe, &size), "container sized");
    if (probe != INVALID_HANDLE_VALUE) CloseHandle(probe);
    TEST_CHECK(TestSupport_FlipByte(container, (unsigned long long)size.QuadPart - 50),
               "payload byte flipped for change attempt");
    /* Snapshot AFTER the flip: the invariant under test is that a refused
     * change leaves the (already tampered) container exactly as-is. */
    TEST_CHECK(TestSupport_CopyFileSimple(container, snapshot), "tampered container snapshotted");

    strcpy_s(oldPassword, sizeof(oldPassword), PW_GOOD2);
    strcpy_s(newPassword, sizeof(newPassword), "m14-new-password-AA77");
    int result = FolderLockerService_ChangePassword(container, oldPassword, sizeof(oldPassword),
                                                    newPassword, sizeof(newPassword), &options);
    TEST_CHECK(result == FL_EXIT_INTEGRITY, "tampered container refuses the password change");

    unsigned char* a = NULL; unsigned char* b = NULL; size_t aLen = 0, bLen = 0;
    TEST_CHECK(TestSupport_ReadWholeFile(snapshot, &a, &aLen) &&
               TestSupport_ReadWholeFile(container, &b, &bLen) &&
               aLen == bLen && memcmp(a, b, aLen) == 0,
               "original container is BYTE-IDENTICAL after the failed change");
    free(a); free(b);

    /* No ciphertext (.new) or plaintext (.part) leftovers of ANY age --
       rollback cleanup handles these immediately; the hour-gated sweep
       is only the crash-orphan backstop. */
    wchar_t parent[1200];
    wcscpy_s(parent, 1200, g_secRoot);
    wchar_t pattern[1300], path[1500];
    int leftovers = 0;
    swprintf_s(pattern, 1300, L"%ls\\*", parent);
    WIN32_FIND_DATAW data;
    HANDLE find = FindFirstFileW(pattern, &data);
    if (find != INVALID_HANDLE_VALUE) {
        do {
            if (wcsstr(data.cFileName, L"chg_vault.flkr.new") != NULL ||
                (wcsstr(data.cFileName, L"chg_vault.flkr.part-") != NULL &&
                 wcsstr(data.cFileName, L".tmp") != NULL)) {
                leftovers++;
            }
        } while (FindNextFileW(find, &data));
        FindClose(find);
    }
    TEST_CHECK(leftovers == 0, "failed change left no .new / .part-* artifacts");

    swprintf_s(path, 1500, L"%ls\\chg_vault.flkr.new", parent);
    TEST_CHECK(!TestSupport_FileExists(path), "explicit check: no chg .new file remains");
}

static void Test_LogNeverContainsPasswordMaterial(void)
{
    printf("Security_Log_NoPasswordMaterial:\n");

    wchar_t source[1200], container[1300];
    swprintf_s(source, 1200, L"%ls\\log_src", g_secRoot);
    swprintf_s(container, 1300, L"%ls\\log_vault.flkr", g_secRoot);
    DeleteFileW(container);
    TEST_CHECK(MakeMiniTree(source), "log-test source built");

    FolderLockerConfig config = FastConfig(10000u, 4096u);
    FolderLockerServiceOptions options;
    memset(&options, 0, sizeof(options));
    options.config = &config;
    char password[64];
    strcpy_s(password, sizeof(password), PW_MARKER);
    TEST_CHECK(FolderLockerService_Lock(source, container, false, password, sizeof(password), &options)
               == FL_EXIT_SUCCESS, "lock with marker password succeeded");

    /* The suite's logger writes folderlocker_tests.log relative to the
     * process CWD; fall back to the executable's directory. */
    wchar_t candidates[2][MAX_PATH];
    DWORD got = GetCurrentDirectoryW(MAX_PATH, candidates[0]);
    TEST_CHECK(got > 0 && got < MAX_PATH, "current directory resolved");
    wcscat_s(candidates[0], MAX_PATH, L"\\folderlocker_tests.log");
    wchar_t exeDir[MAX_PATH];
    got = GetModuleFileNameW(NULL, exeDir, MAX_PATH);
    TEST_CHECK(got > 0, "executable path resolved");
    wchar_t* slash = wcsrchr(exeDir, L'\\');
    if (slash) *slash = L'\0';
    swprintf_s(candidates[1], MAX_PATH, L"%ls\\folderlocker_tests.log", exeDir);

    bool anyLog = false, leaked = false;
    for (int i = 0; i < 2; i++) {
        if (!TestSupport_FileExists(candidates[i])) continue;
        anyLog = true;
        unsigned char* bytes = NULL; size_t length = 0;
        if (!TestSupport_ReadWholeFile(candidates[i], &bytes, &length)) continue;
        if (SearchBytes(bytes, length, PW_MARKER, strlen(PW_MARKER)) != NULL) {
            leaked = true;
        }
        free(bytes);
    }
    TEST_CHECK(anyLog, "at least one suite log file located");
    TEST_CHECK(!leaked, "the marker password appears NOWHERE in the logs");
}

void RunSecurityTests(int* outRun, int* outPassed)
{
    printf("--- Security contract tests ---\n");
    g_testsRun = 0;
    g_testsPassed = 0;

    wchar_t tempPath[MAX_PATH];
    DWORD length = GetTempPathW(MAX_PATH, tempPath);
    TEST_CHECK(length > 0 && length < MAX_PATH, "Windows temporary directory is available");
    if (length == 0 || length >= MAX_PATH) { *outRun = g_testsRun; *outPassed = g_testsPassed; return; }

    swprintf_s(g_secRoot, 1040, L"%lsFolderLockerSecurityTest", tempPath);
    TestSupport_RecursiveDelete(g_secRoot);
    if (!CreateDirectoryW(g_secRoot, NULL)) {
        TEST_CHECK(false, "security test root directory can be created");
        *outRun = g_testsRun; *outPassed = g_testsPassed;
        return;
    }

    Test_SecureDeleteBasics();
    Test_SecureDeleteFailClosed();
    Test_SecureDeleteReadOnly();
    Test_VolumeGateConsistency();
    Test_StaleStagingSweep();
    Test_StaleChangeTempSweep();
    Test_UnlockFailureLeavesNoStagingOrphans();
    Test_ChangePasswordFailureOriginalIntactNoTemps();
    Test_LogNeverContainsPasswordMaterial();

    TestSupport_RecursiveDelete(g_secRoot);

    *outRun = g_testsRun;
    *outPassed = g_testsPassed;
}
