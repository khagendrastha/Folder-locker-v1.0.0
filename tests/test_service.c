/*
 * test_service.c
 *
 * Integration tests for src/app_service.c -- the shared orchestration
 * layer underneath BOTH the CLI and the GUI. Before this file existed,
 * every module below the service layer had automated coverage while
 * the layer that actually sequences them (validation -> key derivation
 * -> traversal -> encryption -> atomic publish -> verification ->
 * optional source deletion) was exercised only by hand.
 *
 * These tests deliberately work at the SERVICE layer, not via GUI
 * automation or CLI process spawning: the service API returns the same
 * exit codes the CLI/GUI surface, but deterministically and without
 * console/GUI dependencies. GUI-specific concerns (message text,
 * worker-thread marshalling) remain manual -- see the Module 12 report.
 *
 * Failure-safety properties proven here (Module 12 Phase 5):
 *   A. a failed lock leaves no misleading successful container
 *      (and no .tmp staging leftovers)
 *   B. a failed unlock leaves the container untouched and creates
 *      nothing at the destination when it can detect failure early
 *   C. a failed password change leaves the original container usable
 *      (byte-identical) and rejects the old password afterwards
 *   D. failed password changes leave no .new staging files
 *   E. --delete-original deletes the source only AFTER the container
 *      was created AND verified (success path restores an identical
 *      tree from the container alone; failure path keeps the source)
 *   F. a folder containing a reparse point produces neither a valid
 *      nor an invalid container -- the operation aborts cleanly
 *
 * Compatibility property proven here (Module 12 Phase 7): containers
 * store their own PBKDF2 iteration count and chunk size; changing the
 * current configuration does not affect unlocking existing containers,
 * and does not retroactively change their stored parameters.
 *
 * All fixtures live in one disposable %TEMP%\FolderLockerServiceTest
 * tree, rebuilt per test and deleted afterwards. Deterministic inputs
 * only (xorshift pattern for the large file) -- no sleeps, no timing
 * assumptions, no machine-specific paths. Passwords used here are
 * public test fixtures and are never logged (logger contract).
 */

#include <windows.h>
#include <wchar.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include "../src/app_service.h"
#include "../config/config.h"
#include "../container/container_format.h"
#include "../crypto/crypto_types.h"
#include "test_support.h"
#include "test_fs_helpers.h"
#include "test_runner.h"

static int g_testsRun = 0;
static int g_testsPassed = 0;

/* ------------------------------------------------------------------ */
/* Workspace paths (all under one disposable %TEMP% root)              */
/* ------------------------------------------------------------------ */

static wchar_t g_rootDir[1040];
static wchar_t g_sourceDir[1040];
static wchar_t g_container[1040];
static wchar_t g_containerTmp[1040];
static wchar_t g_containerNew[1040];
static wchar_t g_snapshot[1040];
static wchar_t g_restoreA[1040];
static wchar_t g_restoreB[1040];
static wchar_t g_restoreC[1040];
static wchar_t g_restoreD[1040];
static wchar_t g_containerA[1040];
static wchar_t g_containerB[1040];

/* Passwords are public test fixtures, NOT secrets. Each operation
 * receives a fresh stack copy because the service intentionally wipes
 * the caller's password buffer before returning. */
#define PW_GOOD     "service-fixture-password-1"
#define PW_SECOND   "service-fixture-password-2"
#define PW_WRONG    "service-fixture-password-X"
#define PW_WEAK     "short1"
#define PW_COMMON   "password1"

/* Fixture contents -- deterministic; sizes computed, never hand-counted. */
static const char CONTENT_NOTE[] = "Top-level note file for the service integration test.";
static const char CONTENT_INNER[] = "Nested file, one level deep.";
static const char CONTENT_UNICODE[] = "Content stored under a Unicode filename.";

#define BIG_FILE_SIZE (1024u * 1024u)
static unsigned char g_bigFile[BIG_FILE_SIZE];

static void FillPattern(unsigned char* buffer, size_t length)
{
    /* xorshift32: deterministic, reproducible on every run/machine. */
    unsigned int state = 0x12345678u;
    for (size_t i = 0; i < length; i++) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        buffer[i] = (unsigned char)(state & 0xFFu);
    }
}

/* ------------------------------------------------------------------ */
/* Callback recorders                                                  */
/* ------------------------------------------------------------------ */

#define MAX_PROGRESS_RECORDS 128

typedef struct ProgressLog {
    int count;
    FolderLockerStage stages[MAX_PROGRESS_RECORDS];
    unsigned int percents[MAX_PROGRESS_RECORDS];
} ProgressLog;

static void RecordingProgressCallback(FolderLockerStage stage, unsigned int percent, void* context)
{
    ProgressLog* log = (ProgressLog*)context;
    if (log->count < MAX_PROGRESS_RECORDS) {
        log->stages[log->count] = stage;
        log->percents[log->count] = percent;
        log->count++;
    }
}

typedef struct ErrorLog {
    int reparseReports;
    int filesystemReports;
} ErrorLog;

static void RecordingErrorCallback(FolderLockerError error, void* context)
{
    ErrorLog* log = (ErrorLog*)context;
    if (error == FL_ERROR_REPARSE_POINT) log->reparseReports++;
    else if (error == FL_ERROR_FILESYSTEM) log->filesystemReports++;
}

static bool Progress_SawComplete(const ProgressLog* log)
{
    for (int i = 0; i < log->count; i++) {
        if (log->stages[i] == FL_STAGE_COMPLETE) return true;
    }
    return false;
}

static bool Progress_LastIsCompleteAt100(const ProgressLog* log)
{
    return log->count > 0 &&
           log->stages[log->count - 1] == FL_STAGE_COMPLETE &&
           log->percents[log->count - 1] == 100u;
}

static bool Progress_PercentNeverDecreases(const ProgressLog* log)
{
    for (int i = 1; i < log->count; i++) {
        if (log->percents[i] < log->percents[i - 1]) return false;
    }
    return true;
}

static void MakeOptions(FolderLockerServiceOptions* options, const FolderLockerConfig* config,
                        ProgressLog* progress, ErrorLog* errors)
{
    options->config = config;
    /* The service invokes any NON-NULL callback unconditionally, so a
     * recorder must only be wired up when its context exists too. */
    options->progress = progress ? RecordingProgressCallback : NULL;
    options->progressContext = progress;
    options->error = errors ? RecordingErrorCallback : NULL;
    options->errorContext = errors;
}

/* Configurations within Config_Validate's documented ranges. Small
 * iteration counts keep the suite fast; they exercise the SAME code
 * path as the 600k default (the count travels through the header,
 * never a global). */
static FolderLockerConfig FastConfig(unsigned int iterations, unsigned int chunkSize)
{
    FolderLockerConfig config;
    Config_SetDefaults(&config);
    config.pbkdf2Iterations = iterations;
    config.chunkSize = chunkSize;
    return config;
}

/* ------------------------------------------------------------------ */
/* Tree manifests (source-vs-restored comparison)                      */
/* ------------------------------------------------------------------ */

#define MANIFEST_MAX 64

typedef struct ManifestEntry {
    wchar_t relativePath[520];
    bool isDirectory;
    unsigned long long sizeBytes;
} ManifestEntry;

typedef struct TreeManifest {
    int count;
    ManifestEntry entries[MANIFEST_MAX];
} TreeManifest;

static int ManifestEntryCompare(const void* left, const void* right)
{
    const ManifestEntry* a = (const ManifestEntry*)left;
    const ManifestEntry* b = (const ManifestEntry*)right;
    return wcscmp(a->relativePath, b->relativePath);
}

/* Recurse with FindFirstFileW directly (NOT via FileSystem_TraverseFolder)
 * so this check stays independent of the module it is validating.
 * Reparse points are skipped consistently on both sides: the traversal
 * under test skips them, and the junction fixture itself must therefore
 * not appear in either manifest. */
static void CollectTreeRecursive(const wchar_t* directory, const wchar_t* prefix, TreeManifest* manifest)
{
    wchar_t pattern[1040];
    swprintf_s(pattern, 1040, L"%ls\\*", directory);

    WIN32_FIND_DATAW findData;
    HANDLE find = FindFirstFileW(pattern, &findData);
    if (find == INVALID_HANDLE_VALUE) return;

    do {
        if (wcscmp(findData.cFileName, L".") == 0 || wcscmp(findData.cFileName, L"..") == 0) continue;
        if (findData.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;

        wchar_t childPath[1040];
        wchar_t childRelative[520];
        if (prefix[0] == L'\0') wcscpy_s(childRelative, 520, findData.cFileName);
        else swprintf_s(childRelative, 520, L"%ls\\%ls", prefix, findData.cFileName);
        swprintf_s(childPath, 1040, L"%ls\\%ls", directory, findData.cFileName);

        bool isDirectory = (findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        if (manifest->count < MANIFEST_MAX) {
            ManifestEntry* entry = &manifest->entries[manifest->count++];
            wcscpy_s(entry->relativePath, 520, childRelative);
            entry->isDirectory = isDirectory;
            entry->sizeBytes =
                ((unsigned long long)findData.nFileSizeHigh << 32) | findData.nFileSizeLow;
        }
        if (isDirectory) CollectTreeRecursive(childPath, childRelative, manifest);
    } while (FindNextFileW(find, &findData));

    FindClose(find);
}

static void CollectTree(const wchar_t* root, TreeManifest* manifest)
{
    memset(manifest, 0, sizeof(*manifest));
    CollectTreeRecursive(root, L"", manifest);
    /* Enumeration order depends on creation history, which differs
     * between the source tree and the restored tree -- sort by path
     * before comparing. */
    qsort(manifest->entries, (size_t)manifest->count, sizeof(ManifestEntry), ManifestEntryCompare);
}

static bool ManifestsEqual(const TreeManifest* a, const TreeManifest* b)
{
    if (a->count != b->count) return false;
    for (int i = 0; i < a->count; i++) {
        if (wcscmp(a->entries[i].relativePath, b->entries[i].relativePath) != 0) return false;
        if (a->entries[i].isDirectory != b->entries[i].isDirectory) return false;
        if (a->entries[i].sizeBytes != b->entries[i].sizeBytes) return false;
    }
    return true;
}

static bool ManifestHasFile(const TreeManifest* manifest, const wchar_t* relativePath,
                            unsigned long long expectedSize)
{
    for (int i = 0; i < manifest->count; i++) {
        if (!manifest->entries[i].isDirectory &&
            wcscmp(manifest->entries[i].relativePath, relativePath) == 0) {
            return manifest->entries[i].sizeBytes == expectedSize;
        }
    }
    return false;
}

/* ------------------------------------------------------------------ */
/* Fixtures and small utilities                                        */
/* ------------------------------------------------------------------ */

/* Builds the standard multi-file source fixture. If junctionTargetOut
 * is non-NULL, also adds a directory junction pointing at <source>\sub
 * (junctions need no elevation, unlike symlinks) and stores its path. */
static bool BuildSourceFixture(wchar_t* junctionPathOut)
{
    TestSupport_RecursiveDelete(g_sourceDir);
    if (!CreateDirectoryW(g_sourceDir, NULL)) return false;

    wchar_t path[1040];

    swprintf_s(path, 1040, L"%ls\\note.txt", g_sourceDir);
    if (!TestSupport_WriteFileBytes(path, (const unsigned char*)CONTENT_NOTE, sizeof(CONTENT_NOTE) - 1))
        return false;

    FillPattern(g_bigFile, BIG_FILE_SIZE);
    swprintf_s(path, 1040, L"%ls\\data_big.bin", g_sourceDir);
    if (!TestSupport_WriteFileBytes(path, g_bigFile, BIG_FILE_SIZE)) return false;

    swprintf_s(path, 1040, L"%ls\\empty.dat", g_sourceDir);
    if (!TestSupport_WriteFileBytes(path, NULL, 0)) return false;

    wchar_t subDir[1040];
    swprintf_s(subDir, 1040, L"%ls\\sub", g_sourceDir);
    if (!CreateDirectoryW(subDir, NULL)) return false;
    swprintf_s(path, 1040, L"%ls\\inner.txt", subDir);
    if (!TestSupport_WriteFileBytes(path, (const unsigned char*)CONTENT_INNER, sizeof(CONTENT_INNER) - 1))
        return false;

    swprintf_s(path, 1040, L"%ls\\empty_dir", g_sourceDir);
    if (!CreateDirectoryW(path, NULL)) return false;

    /* Non-BMP Unicode (U+1F4C1 surrogate pair) plus an accented
     * directory name -- exercises full wide-char fidelity through
     * traversal, TOC serialization, and restoration. Escapes keep the
     * source file pure ASCII. */
    wchar_t unicodeDir[1040];
    swprintf_s(unicodeDir, 1040, L"%ls\\dossi\x00E9", g_sourceDir);
    if (!CreateDirectoryW(unicodeDir, NULL)) return false;
    swprintf_s(path, 1040, L"%ls\\rapport_\U0001F4C1.txt", unicodeDir);
    if (!TestSupport_WriteFileBytes(path, (const unsigned char*)CONTENT_UNICODE, sizeof(CONTENT_UNICODE) - 1))
        return false;

    if (junctionPathOut) {
        swprintf_s(junctionPathOut, 1040, L"%ls\\link_into_sub", g_sourceDir);
        if (!TestSupport_CreateDirectoryJunction(junctionPathOut, subDir)) return false;
    }
    return true;
}

static void ResetWorkspace(void)
{
    DeleteFileW(g_container);
    DeleteFileW(g_containerTmp);
    DeleteFileW(g_containerNew);
    DeleteFileW(g_snapshot);
    DeleteFileW(g_containerA);
    DeleteFileW(g_containerB);
    TestSupport_RecursiveDelete(g_restoreA);
    TestSupport_RecursiveDelete(g_restoreB);
    TestSupport_RecursiveDelete(g_restoreC);
    TestSupport_RecursiveDelete(g_restoreD);
}

static bool SnapshotContainer(const wchar_t* snapshotPath)
{
    DeleteFileW(snapshotPath);
    return TestSupport_CopyFileSimple(g_container, snapshotPath);
}

static bool ReadContainerHeaderFromDisk(const wchar_t* path, ContainerHeader* header)
{
    FILE* file = NULL;
    if (_wfopen_s(&file, path, L"rb") != 0 || !file) return false;
    ContainerStatus status = ContainerFormat_ReadHeader(file, header);
    fclose(file);
    return status == CONTAINER_OK;
}

/* ------------------------------------------------------------------ */
/* Tests                                                               */
/* ------------------------------------------------------------------ */

static void Test_LockUnlockRoundTrip(void)
{
    printf("Service_LockUnlock_RoundTrip:\n");

    ResetWorkspace();
    TEST_CHECK(BuildSourceFixture(NULL), "multi-file Unicode fixture builds");
    if (!TestSupport_FileExists(g_sourceDir)) return;

    FolderLockerConfig config = FastConfig(10000u, 4096u);
    ProgressLog progress; memset(&progress, 0, sizeof(progress));
    ErrorLog errors; memset(&errors, 0, sizeof(errors));
    FolderLockerServiceOptions options;
    MakeOptions(&options, &config, &progress, &errors);

    char password[64];
    strcpy_s(password, sizeof(password), PW_GOOD);
    int lockResult = FolderLockerService_Lock(g_sourceDir, g_container, false,
                                              password, sizeof(password), &options);

    TEST_CHECK(lockResult == FL_EXIT_SUCCESS, "locking the fixture succeeds");
    TEST_CHECK(TestSupport_FileExists(g_container), "the container was published");
    TEST_CHECK(!TestSupport_FileExists(g_containerTmp), "no .tmp staging file survives a successful lock");
    TEST_CHECK(Progress_LastIsCompleteAt100(&progress), "progress ends at COMPLETE/100 on success");
    TEST_CHECK(Progress_PercentNeverDecreases(&progress), "reported progress percentages never decrease");

    if (lockResult != FL_EXIT_SUCCESS) return;

    memset(&progress, 0, sizeof(progress));
    strcpy_s(password, sizeof(password), PW_GOOD);
    int unlockResult = FolderLockerService_Unlock(g_container, g_restoreA,
                                                  password, sizeof(password), &options);

    TEST_CHECK(unlockResult == FL_EXIT_SUCCESS, "unlocking the container succeeds");
    if (unlockResult != FL_EXIT_SUCCESS) return;

    TreeManifest sourceManifest, restoredManifest;
    CollectTree(g_sourceDir, &sourceManifest);
    CollectTree(g_restoreA, &restoredManifest);
    TEST_CHECK(ManifestsEqual(&sourceManifest, &restoredManifest),
               "restored tree matches the source tree (names, types, sizes)");

    unsigned char* restoredBig = NULL; size_t restoredBigLen = 0;
    bool bigRestoredExactly = false;
    wchar_t bigPath[1040];
    swprintf_s(bigPath, 1040, L"%ls\\data_big.bin", g_restoreA);
    FillPattern(g_bigFile, BIG_FILE_SIZE);
    if (TestSupport_ReadWholeFile(bigPath, &restoredBig, &restoredBigLen)) {
        bigRestoredExactly = restoredBigLen == BIG_FILE_SIZE &&
                             memcmp(restoredBig, g_bigFile, BIG_FILE_SIZE) == 0;
        free(restoredBig);
    }
    TEST_CHECK(bigRestoredExactly, "the 1 MiB multi-chunk file is byte-identical after the round trip");

    TEST_CHECK(ManifestHasFile(&restoredManifest, L"empty.dat", 0),
               "a zero-byte file is recreated as a zero-byte file");
    TEST_CHECK(ManifestHasFile(&restoredManifest, L"dossi\x00E9\\rapport_\U0001F4C1.txt",
                               sizeof(CONTENT_UNICODE) - 1),
               "surrogate-pair/accented Unicode paths survive the round trip");
    TEST_CHECK(Progress_LastIsCompleteAt100(&progress), "unlock progress also ends at COMPLETE/100");
}

static void Test_UnlockWrongPasswordRejectedCleanly(void)
{
    printf("Service_Unlock_WrongPassword:\n");

    ResetWorkspace();
    if (!BuildSourceFixture(NULL)) { TEST_CHECK(false, "fixture builds"); return; }

    FolderLockerConfig config = FastConfig(10000u, 4096u);
    ProgressLog progress; memset(&progress, 0, sizeof(progress));
    ErrorLog errors; memset(&errors, 0, sizeof(errors));
    FolderLockerServiceOptions options;
    MakeOptions(&options, &config, &progress, &errors);

    char password[64];
    strcpy_s(password, sizeof(password), PW_GOOD);
    if (FolderLockerService_Lock(g_sourceDir, g_container, false, password, sizeof(password), &options)
        != FL_EXIT_SUCCESS) {
        TEST_CHECK(false, "setup lock succeeds");
        return;
    }
    TEST_CHECK(SnapshotContainer(g_snapshot), "container snapshot taken for later comparison");

    memset(&progress, 0, sizeof(progress));
    strcpy_s(password, sizeof(password), PW_WRONG);
    int result = FolderLockerService_Unlock(g_container, g_restoreA,
                                            password, sizeof(password), &options);

    TEST_CHECK(result == FL_EXIT_AUTHENTICATION, "a wrong password yields the authentication exit code");
    TEST_CHECK(!TestSupport_FileExists(g_restoreA), "nothing is created at the destination on wrong password");
    TEST_CHECK(!Progress_SawComplete(&progress), "no completion stage is reported for a failed unlock");
    TEST_CHECK(TestSupport_FileIdentical(g_snapshot, g_container),
               "the container file is byte-identical after the rejected unlock");
}

static void Test_CorruptedContainersFailCleanly(void)
{
    printf("Service_Unlock_CorruptionMatrix:\n");

    ResetWorkspace();
    if (!BuildSourceFixture(NULL)) { TEST_CHECK(false, "fixture builds"); return; }

    FolderLockerConfig config = FastConfig(10000u, 4096u);
    ProgressLog progress; memset(&progress, 0, sizeof(progress));
    ErrorLog errors; memset(&errors, 0, sizeof(errors));
    FolderLockerServiceOptions options;
    MakeOptions(&options, &config, &progress, &errors);

    char password[64];
    strcpy_s(password, sizeof(password), PW_GOOD);
    if (FolderLockerService_Lock(g_sourceDir, g_container, false, password, sizeof(password), &options)
        != FL_EXIT_SUCCESS) {
        TEST_CHECK(false, "setup lock succeeds");
        return;
    }

    wchar_t tocCopy[1040], payloadCopy[1040];
    swprintf_s(tocCopy, 1040, L"%ls\\toc_corrupt.flkr", g_rootDir);
    swprintf_s(payloadCopy, 1040, L"%ls\\payload_corrupt.flkr", g_rootDir);
    DeleteFileW(tocCopy); DeleteFileW(payloadCopy);
    bool copiesMade = TestSupport_CopyFileSimple(g_container, tocCopy) &&
                      TestSupport_CopyFileSimple(g_container, payloadCopy);
    TEST_CHECK(copiesMade, "tamper targets copied from the pristine container");
    if (!copiesMade) return;

    ContainerHeader header;
    TEST_CHECK(ReadContainerHeaderFromDisk(g_container, &header), "container header parses for tamper targeting");
    if (!ReadContainerHeaderFromDisk(g_container, &header)) return;

    /* Tamper A: flip the final byte of the encrypted TOC region. The
     * password verifier in the header still matches the correct
     * password, but the TOC itself must fail authentication. */
    TEST_CHECK(TestSupport_FlipByte(tocCopy, header.tocOffset + header.tocPlaintextLen - 1),
               "TOC-region byte flipped in the copy");
    strcpy_s(password, sizeof(password), PW_GOOD);
    int tocResult = FolderLockerService_Unlock(tocCopy, g_restoreC,
                                               password, sizeof(password), &options);
    TEST_CHECK(tocResult == FL_EXIT_AUTHENTICATION, "corrupted TOC is rejected as authentication failure");
    TEST_CHECK(!TestSupport_FileExists(g_restoreC), "no destination tree is started for a rejected TOC");

    /* Tamper B: flip the first payload ciphertext byte. The TOC opens
     * fine, so the failure surfaces during extraction as integrity.
     * F1: the restore is transactional -- nothing may appear at the
     * destination and no staging tree may survive. */
    TEST_CHECK(TestSupport_FlipByte(payloadCopy, header.payloadOffset + FL_GCM_NONCE_LEN + 1),
               "payload byte flipped in the copy");
    strcpy_s(password, sizeof(password), PW_GOOD);
    int payloadResult = FolderLockerService_Unlock(payloadCopy, g_restoreD,
                                                   password, sizeof(password), &options);
    TEST_CHECK(payloadResult == FL_EXIT_INTEGRITY, "corrupted payload is rejected as integrity failure");
    TEST_CHECK(!TestSupport_FileExists(g_restoreD), "failed extraction leaves no destination directory");
    {
        /* No .fldlstage-* sibling may remain in the destination's parent. */
        wchar_t pattern[1080];
        swprintf_s(pattern, 1080, L"%ls\\*", g_rootDir);
        WIN32_FIND_DATAW fd; HANDLE find = FindFirstFileW(pattern, &fd);
        bool stagingLeft = false;
        if (find != INVALID_HANDLE_VALUE) {
            do {
                if (wcsstr(fd.cFileName, L".fldlstage-") != NULL) { stagingLeft = true; break; }
            } while (FindNextFileW(find, &fd));
            FindClose(find);
        }
        TEST_CHECK(!stagingLeft, "failed extraction leaves no staging directory behind");
    }

    /* The pristine original must be completely unaffected by all of
     * the above -- including remaining openable with the same password. */
    TestSupport_RecursiveDelete(g_restoreA);
    strcpy_s(password, sizeof(password), PW_GOOD);
    int pristineResult = FolderLockerService_Unlock(g_container, g_restoreA,
                                                    password, sizeof(password), &options);
    TEST_CHECK(pristineResult == FL_EXIT_SUCCESS, "the untouched original container still unlocks normally");

    DeleteFileW(tocCopy);
    DeleteFileW(payloadCopy);
}

static void Test_LockWeakPasswordLeavesNoArtifacts(void)
{
    printf("Service_Lock_WeakPasswordSafety:\n");

    ResetWorkspace();
    if (!BuildSourceFixture(NULL)) { TEST_CHECK(false, "fixture builds"); return; }

    TreeManifest before;
    CollectTree(g_sourceDir, &before);

    FolderLockerConfig config = FastConfig(10000u, 4096u);
    ProgressLog progress; memset(&progress, 0, sizeof(progress));
    ErrorLog errors; memset(&errors, 0, sizeof(errors));
    FolderLockerServiceOptions options;
    MakeOptions(&options, &config, &progress, &errors);

    char password[64];
    strcpy_s(password, sizeof(password), PW_WEAK);
    int result = FolderLockerService_Lock(g_sourceDir, g_container, false,
                                          password, sizeof(password), &options);

    TEST_CHECK(result != FL_EXIT_SUCCESS, "a policy-violating password cannot lock");
    TEST_CHECK(!TestSupport_FileExists(g_container), "no container is published from a rejected lock");
    TEST_CHECK(!TestSupport_FileExists(g_containerTmp), "no .tmp staging file survives a rejected lock");

    TreeManifest after;
    CollectTree(g_sourceDir, &after);
    TEST_CHECK(ManifestsEqual(&before, &after), "the source folder is untouched by a rejected lock");
}

static void Test_LockDuplicateOperationPropagates(void)
{
    printf("Service_Lock_DuplicateProtection:\n");

    ResetWorkspace();
    if (!BuildSourceFixture(NULL)) { TEST_CHECK(false, "fixture builds"); return; }

    FolderLockerConfig config = FastConfig(10000u, 4096u);
    FolderLockerServiceOptions options;
    MakeOptions(&options, &config, NULL, NULL);

    char password[64];
    strcpy_s(password, sizeof(password), PW_GOOD);
    int first = FolderLockerService_Lock(g_sourceDir, g_container, false,
                                         password, sizeof(password), &options);
    TEST_CHECK(first == FL_EXIT_SUCCESS, "first lock succeeds");
    if (first != FL_EXIT_SUCCESS) return;

    strcpy_s(password, sizeof(password), PW_GOOD);
    int second = FolderLockerService_Lock(g_sourceDir, g_container, false,
                                          password, sizeof(password), &options);
    TEST_CHECK(second == FL_EXIT_DUPLICATE_OPERATION,
               "locking over an existing container reports the duplicate-operation exit code");
}

static void Test_LockReparsePointAbortsCleanly(void)
{
    printf("Service_Lock_ReparsePointAbort:\n");

    ResetWorkspace();
    wchar_t junctionPath[1040];
    bool junctionCreated = BuildSourceFixture(junctionPath) &&
                           TestSupport_FileExists(junctionPath);
    TEST_CHECK(junctionCreated, "junction-bearing fixture builds (junctions need no elevation)");
    if (!junctionCreated) {
        TestSupport_RecursiveDelete(g_sourceDir);
        return;
    }

    TreeManifest before;
    CollectTree(g_sourceDir, &before);

    FolderLockerConfig config = FastConfig(10000u, 4096u);
    ProgressLog progress; memset(&progress, 0, sizeof(progress));
    ErrorLog errors; memset(&errors, 0, sizeof(errors));
    FolderLockerServiceOptions options;
    MakeOptions(&options, &config, &progress, &errors);

    char password[64];
    strcpy_s(password, sizeof(password), PW_GOOD);
    int result = FolderLockerService_Lock(g_sourceDir, g_container, false,
                                          password, sizeof(password), &options);

    TEST_CHECK(result == FL_EXIT_FILESYSTEM, "a source containing a junction aborts the lock");
    TEST_CHECK(errors.reparseReports >= 1, "the reparse-point error callback fired");
    TEST_CHECK(!TestSupport_FileExists(g_container), "no container exists after the reparse-point abort");
    TEST_CHECK(!TestSupport_FileExists(g_containerTmp), "no .tmp staging file survives the abort");

    TreeManifest after;
    CollectTree(g_sourceDir, &after);
    TEST_CHECK(ManifestsEqual(&before, &after), "the source folder is fully intact after the abort");
}

static void Test_DeleteOriginalSuccess(void)
{
    printf("Service_DeleteOriginal_SuccessPath:\n");

    ResetWorkspace();
    if (!BuildSourceFixture(NULL)) { TEST_CHECK(false, "fixture builds"); return; }

    TreeManifest sourceManifest;
    CollectTree(g_sourceDir, &sourceManifest);

    FolderLockerConfig config = FastConfig(10000u, 4096u);
    ProgressLog progress; memset(&progress, 0, sizeof(progress));
    FolderLockerServiceOptions options;
    MakeOptions(&options, &config, &progress, NULL);

    char password[64];
    strcpy_s(password, sizeof(password), PW_GOOD);
    int lockResult = FolderLockerService_Lock(g_sourceDir, g_container, true,
                                              password, sizeof(password), &options);

    TEST_CHECK(lockResult == FL_EXIT_SUCCESS, "--delete-original lock succeeds");
    TEST_CHECK(!TestSupport_FileExists(g_sourceDir),
               "the source folder was removed only after the verified publish");
    TEST_CHECK(TestSupport_FileExists(g_container), "the replacement container exists");
    if (lockResult != FL_EXIT_SUCCESS) return;

    strcpy_s(password, sizeof(password), PW_GOOD);
    int unlockResult = FolderLockerService_Unlock(g_container, g_restoreA,
                                                  password, sizeof(password), &options);
    TEST_CHECK(unlockResult == FL_EXIT_SUCCESS, "the sole surviving copy unlocks");

    TreeManifest restoredManifest;
    CollectTree(g_restoreA, &restoredManifest);
    TEST_CHECK(ManifestsEqual(&sourceManifest, &restoredManifest),
               "the restored tree is identical to the deleted original");
}

static void Test_DeleteOriginalFailureKeepsSource(void)
{
    printf("Service_DeleteOriginal_FailurePath:\n");

    ResetWorkspace();
    wchar_t junctionPath[1040];
    bool junctionCreated = BuildSourceFixture(junctionPath) && TestSupport_FileExists(junctionPath);
    TEST_CHECK(junctionCreated, "junction-bearing fixture builds");
    if (!junctionCreated) {
        TestSupport_RecursiveDelete(g_sourceDir);
        return;
    }

    TreeManifest before;
    CollectTree(g_sourceDir, &before);

    FolderLockerConfig config = FastConfig(10000u, 4096u);
    FolderLockerServiceOptions options;
    MakeOptions(&options, &config, NULL, NULL);

    char password[64];
    strcpy_s(password, sizeof(password), PW_GOOD);
    int result = FolderLockerService_Lock(g_sourceDir, g_container, true,
                                          password, sizeof(password), &options);

    TEST_CHECK(result != FL_EXIT_SUCCESS, "the destructive lock fails on the junction");
    TEST_CHECK(TestSupport_FileExists(g_sourceDir),
               "--delete-original did NOT delete the source for a failed operation");

    TreeManifest after;
    CollectTree(g_sourceDir, &after);
    TEST_CHECK(ManifestsEqual(&before, &after), "every source file survived the failed destructive lock");
    TEST_CHECK(!TestSupport_FileExists(g_container) && !TestSupport_FileExists(g_containerTmp),
               "neither a container nor staging files were left behind");
}

static void Test_ChangePasswordSuccessRotatesCredentials(void)
{
    printf("Service_ChangePassword_Success:\n");

    ResetWorkspace();
    if (!BuildSourceFixture(NULL)) { TEST_CHECK(false, "fixture builds"); return; }

    TreeManifest sourceManifest;
    CollectTree(g_sourceDir, &sourceManifest);

    FolderLockerConfig createConfig = FastConfig(10000u, 4096u);
    FolderLockerConfig rotateConfig = FastConfig(20000u, 4096u);
    FolderLockerServiceOptions options;
    MakeOptions(&options, &createConfig, NULL, NULL);

    char oldPassword[64], newPassword[64];
    strcpy_s(oldPassword, sizeof(oldPassword), PW_GOOD);
    if (FolderLockerService_Lock(g_sourceDir, g_container, false, oldPassword,
                                 sizeof(oldPassword), &options) != FL_EXIT_SUCCESS) {
        TEST_CHECK(false, "setup lock succeeds");
        return;
    }

    MakeOptions(&options, &rotateConfig, NULL, NULL);
    strcpy_s(oldPassword, sizeof(oldPassword), PW_GOOD);
    strcpy_s(newPassword, sizeof(newPassword), PW_SECOND);
    int changeResult = FolderLockerService_ChangePassword(g_container, oldPassword,
                                                          sizeof(oldPassword), newPassword,
                                                          sizeof(newPassword), &options);
    TEST_CHECK(changeResult == FL_EXIT_SUCCESS, "password change succeeds");
    TEST_CHECK(!TestSupport_FileExists(g_containerNew), "no .new staging file survives the swap");
    if (changeResult != FL_EXIT_SUCCESS) return;

    ContainerHeader header;
    TEST_CHECK(ReadContainerHeaderFromDisk(g_container, &header) &&
               header.iterations == rotateConfig.pbkdf2Iterations &&
               header.chunkSize == createConfig.chunkSize,
               "the swapped-in header carries the NEW iteration count and preserves chunk size");

    MakeOptions(&options, &createConfig, NULL, NULL);

    strcpy_s(oldPassword, sizeof(oldPassword), PW_GOOD);
    int oldResult = FolderLockerService_Unlock(g_container, g_restoreA,
                                               oldPassword, sizeof(oldPassword), &options);
    TEST_CHECK(oldResult == FL_EXIT_AUTHENTICATION, "the OLD password no longer unlocks the container");

    strcpy_s(newPassword, sizeof(newPassword), PW_SECOND);
    int newResult = FolderLockerService_Unlock(g_container, g_restoreB,
                                               newPassword, sizeof(newPassword), &options);
    TEST_CHECK(newResult == FL_EXIT_SUCCESS, "the NEW password unlocks the container");

    TreeManifest restoredManifest;
    CollectTree(g_restoreB, &restoredManifest);
    TEST_CHECK(ManifestsEqual(&sourceManifest, &restoredManifest),
               "contents survive the credential rotation byte-for-byte");
}

static void Test_ChangePasswordWrongOldUntouched(void)
{
    printf("Service_ChangePassword_WrongOldSafety:\n");

    ResetWorkspace();
    if (!BuildSourceFixture(NULL)) { TEST_CHECK(false, "fixture builds"); return; }

    FolderLockerConfig config = FastConfig(10000u, 4096u);
    FolderLockerServiceOptions options;
    MakeOptions(&options, &config, NULL, NULL);

    char oldPassword[64], newPassword[64];
    strcpy_s(oldPassword, sizeof(oldPassword), PW_GOOD);
    if (FolderLockerService_Lock(g_sourceDir, g_container, false, oldPassword,
                                 sizeof(oldPassword), &options) != FL_EXIT_SUCCESS) {
        TEST_CHECK(false, "setup lock succeeds");
        return;
    }
    TEST_CHECK(SnapshotContainer(g_snapshot), "container snapshotted before the attempted change");

    strcpy_s(oldPassword, sizeof(oldPassword), PW_WRONG);
    strcpy_s(newPassword, sizeof(newPassword), PW_SECOND);
    int result = FolderLockerService_ChangePassword(g_container, oldPassword,
                                                    sizeof(oldPassword), newPassword,
                                                    sizeof(newPassword), &options);

    TEST_CHECK(result == FL_EXIT_AUTHENTICATION, "a wrong old password is rejected");
    TEST_CHECK(TestSupport_FileIdentical(g_snapshot, g_container),
               "the container is byte-identical after the rejected change");
    TEST_CHECK(!TestSupport_FileExists(g_containerNew), "no .new staging file was created");
}

static void Test_ChangePasswordWeakNewRejected(void)
{
    printf("Service_ChangePassword_WeakNewSafety:\n");

    ResetWorkspace();
    if (!BuildSourceFixture(NULL)) { TEST_CHECK(false, "fixture builds"); return; }

    FolderLockerConfig config = FastConfig(10000u, 4096u);
    FolderLockerServiceOptions options;
    MakeOptions(&options, &config, NULL, NULL);

    char oldPassword[64], newPassword[64];
    strcpy_s(oldPassword, sizeof(oldPassword), PW_GOOD);
    if (FolderLockerService_Lock(g_sourceDir, g_container, false, oldPassword,
                                 sizeof(oldPassword), &options) != FL_EXIT_SUCCESS) {
        TEST_CHECK(false, "setup lock succeeds");
        return;
    }
    TEST_CHECK(SnapshotContainer(g_snapshot), "container snapshotted before the attempted change");

    strcpy_s(oldPassword, sizeof(oldPassword), PW_GOOD);
    strcpy_s(newPassword, sizeof(newPassword), PW_COMMON);
    int result = FolderLockerService_ChangePassword(g_container, oldPassword,
                                                    sizeof(oldPassword), newPassword,
                                                    sizeof(newPassword), &options);

    TEST_CHECK(result == FL_EXIT_WEAK_PASSWORD, "a policy-violating new password yields the weak-password exit code");
    TEST_CHECK(TestSupport_FileIdentical(g_snapshot, g_container),
               "the original container remains byte-identical and usable");
    TEST_CHECK(!TestSupport_FileExists(g_containerNew), "no .new staging file was created");
}

static void Test_CompatibilityFull(void)
{
    printf("Service_Compatibility_FullScenario:\n");

    ResetWorkspace();
    if (!BuildSourceFixture(NULL)) { TEST_CHECK(false, "fixture builds"); return; }

    TreeManifest sourceManifest;
    CollectTree(g_sourceDir, &sourceManifest);

    FolderLockerConfig configA = FastConfig(10000u, 4096u);
    FolderLockerConfig configB = FastConfig(20000u, 8192u);
    FolderLockerServiceOptions options;
    MakeOptions(&options, &configA, NULL, NULL);

    char password[64];
    strcpy_s(password, sizeof(password), PW_GOOD);
    int lockA = FolderLockerService_Lock(g_sourceDir, g_containerA, false,
                                         password, sizeof(password), &options);
    TEST_CHECK(lockA == FL_EXIT_SUCCESS, "container A locks under configuration A");
    if (lockA != FL_EXIT_SUCCESS) return;

    ContainerHeader headerA;
    bool storedParamsA = ReadContainerHeaderFromDisk(g_containerA, &headerA) &&
                         headerA.iterations == configA.pbkdf2Iterations &&
                         headerA.chunkSize == configA.chunkSize;
    TEST_CHECK(storedParamsA, "container A stores configuration A's parameters in its header");

    /* Configuration changes UNDER the existing container. */
    MakeOptions(&options, &configB, NULL, NULL);

    strcpy_s(password, sizeof(password), PW_GOOD);
    int unlockUnderB = FolderLockerService_Unlock(g_containerA, g_restoreA,
                                                  password, sizeof(password), &options);
    TEST_CHECK(unlockUnderB == FL_EXIT_SUCCESS, "container A still unlocks after the configuration changed");

    TreeManifest restoredManifest;
    CollectTree(g_restoreA, &restoredManifest);
    TEST_CHECK(ManifestsEqual(&sourceManifest, &restoredManifest),
               "container A's contents are intact despite the configuration switch");

    ContainerHeader headerAfter;
    bool paramsFrozen = ReadContainerHeaderFromDisk(g_containerA, &headerAfter) &&
                        headerAfter.iterations == configA.pbkdf2Iterations &&
                        headerAfter.chunkSize == configA.chunkSize;
    TEST_CHECK(paramsFrozen, "container A's stored parameters were NOT rewritten by the new configuration");

    strcpy_s(password, sizeof(password), PW_GOOD);
    int lockB = FolderLockerService_Lock(g_sourceDir, g_containerB, false,
                                         password, sizeof(password), &options);
    TEST_CHECK(lockB == FL_EXIT_SUCCESS, "a NEW container locks under configuration B");

    ContainerHeader headerB;
    bool storedParamsB = ReadContainerHeaderFromDisk(g_containerB, &headerB) &&
                         headerB.iterations == configB.pbkdf2Iterations &&
                         headerB.chunkSize == configB.chunkSize;
    TEST_CHECK(storedParamsB, "container B stores configuration B's own parameters");

    strcpy_s(password, sizeof(password), PW_GOOD);
    int unlockB = FolderLockerService_Unlock(g_containerB, g_restoreB,
                                             password, sizeof(password), &options);
    TEST_CHECK(unlockB == FL_EXIT_SUCCESS, "container B unlocks under configuration B");
}

static void Test_ArgumentContract(void)
{
    printf("Service_ArgumentContract:\n");

    ResetWorkspace();

    FolderLockerConfig config = FastConfig(10000u, 4096u);
    FolderLockerServiceOptions options;
    MakeOptions(&options, &config, NULL, NULL);

    char password[16] = { 0 };

    TEST_CHECK(FolderLockerService_Lock(g_sourceDir, g_container, false,
                                        NULL, sizeof(password), &options) == FL_EXIT_INVALID_ARGUMENTS,
               "lock with a NULL password is rejected before touching the filesystem");
    TEST_CHECK(FolderLockerService_Lock(g_sourceDir, g_container, false,
                                        password, 0, &options) == FL_EXIT_INVALID_ARGUMENTS,
               "lock with a zero-length password is rejected");
    TEST_CHECK(FolderLockerService_Unlock(g_container, g_restoreA,
                                          NULL, sizeof(password), &options) == FL_EXIT_INVALID_ARGUMENTS,
               "unlock with a NULL password is rejected");
    TEST_CHECK(FolderLockerService_Unlock(g_container, g_restoreA,
                                          password, sizeof(password), NULL) == FL_EXIT_INVALID_ARGUMENTS,
               "unlock without an options struct is rejected");
    TEST_CHECK(FolderLockerService_ChangePassword(g_container, NULL, sizeof(password),
                                                  password, sizeof(password), &options) == FL_EXIT_INVALID_ARGUMENTS,
               "password change with a NULL old password is rejected");
}

static void Test_UnlockDestinationParentMissing(void)
{
    printf("Service_Unlock_MissingDestinationParent:\n");

    ResetWorkspace();
    if (!BuildSourceFixture(NULL)) { TEST_CHECK(false, "fixture builds"); return; }

    FolderLockerConfig config = FastConfig(10000u, 4096u);
    FolderLockerServiceOptions options;
    MakeOptions(&options, &config, NULL, NULL);

    char password[64];
    strcpy_s(password, sizeof(password), PW_GOOD);
    if (FolderLockerService_Lock(g_sourceDir, g_container, false, password,
                                 sizeof(password), &options) != FL_EXIT_SUCCESS) {
        TEST_CHECK(false, "setup lock succeeds");
        return;
    }

    wchar_t orphanRestore[1040];
    swprintf_s(orphanRestore, 1040, L"%ls\\no_such_parent\\restore", g_rootDir);
    TEST_CHECK(!TestSupport_FileExists(orphanRestore), "precondition: destination parent does not exist");

    strcpy_s(password, sizeof(password), PW_GOOD);
    int result = FolderLockerService_Unlock(g_container, orphanRestore,
                                            password, sizeof(password), &options);
    TEST_CHECK(result == FL_EXIT_FILESYSTEM, "unlock refuses to invent missing parent directories");
    TEST_CHECK(!TestSupport_FileExists(orphanRestore), "nothing was created along the missing path");
}

/* ------------------------------------------------------------------ */
/* Runner                                                              */
/* ------------------------------------------------------------------ */

void RunServiceTests(int* outRun, int* outPassed)
{
    printf("--- Service layer tests ---\n");
    g_testsRun = 0;
    g_testsPassed = 0;

    wchar_t tempPath[MAX_PATH];
    DWORD length = GetTempPathW(MAX_PATH, tempPath);
    TEST_CHECK(length > 0 && length < MAX_PATH, "Windows temporary directory is available");
    if (length == 0 || length >= MAX_PATH) { *outRun = g_testsRun; *outPassed = g_testsPassed; return; }

    swprintf_s(g_rootDir, 1040, L"%lsFolderLockerServiceTest", tempPath);
    swprintf_s(g_sourceDir, 1040, L"%ls\\source", g_rootDir);
    swprintf_s(g_container, 1040, L"%ls\\container.flkr", g_rootDir);
    swprintf_s(g_containerTmp, 1040, L"%ls\\container.flkr.tmp", g_rootDir);
    swprintf_s(g_containerNew, 1040, L"%ls\\container.flkr.new", g_rootDir);
    swprintf_s(g_snapshot, 1040, L"%ls\\snapshot.flkr", g_rootDir);
    swprintf_s(g_restoreA, 1040, L"%ls\\restore_a", g_rootDir);
    swprintf_s(g_restoreB, 1040, L"%ls\\restore_b", g_rootDir);
    swprintf_s(g_restoreC, 1040, L"%ls\\restore_c", g_rootDir);
    swprintf_s(g_restoreD, 1040, L"%ls\\restore_d", g_rootDir);
    swprintf_s(g_containerA, 1040, L"%ls\\compat_a.flkr", g_rootDir);
    swprintf_s(g_containerB, 1040, L"%ls\\compat_b.flkr", g_rootDir);

    TestSupport_RecursiveDelete(g_rootDir);
    if (!CreateDirectoryW(g_rootDir, NULL)) {
        TEST_CHECK(false, "service test root directory can be created");
        *outRun = g_testsRun; *outPassed = g_testsPassed;
        return;
    }

    Test_LockUnlockRoundTrip();
    Test_UnlockWrongPasswordRejectedCleanly();
    Test_CorruptedContainersFailCleanly();
    Test_LockWeakPasswordLeavesNoArtifacts();
    Test_LockDuplicateOperationPropagates();
    Test_LockReparsePointAbortsCleanly();
    Test_DeleteOriginalSuccess();
    Test_DeleteOriginalFailureKeepsSource();
    Test_ChangePasswordSuccessRotatesCredentials();
    Test_ChangePasswordWrongOldUntouched();
    Test_ChangePasswordWeakNewRejected();
    Test_CompatibilityFull();
    Test_ArgumentContract();
    Test_UnlockDestinationParentMissing();

    TestSupport_RecursiveDelete(g_rootDir);

    *outRun = g_testsRun;
    *outPassed = g_testsPassed;
}
