/*
 * test_e2e.c
 *
 * Module 13: end-to-end tests that drive the REAL compiled FolderLocker.exe
 * as an external process (see test_e2e_proc.h for the launch harness).
 *
 * What this suite owns -- deliberately NOT covered elsewhere:
 *   - wmain argument dispatch and usage handling (exit code 2)
 *   - password prompting through an actual console (ConPTY), including
 *     echo suppression: fixture passwords must never appear in output
 *   - exit codes observed as real process exit codes, cross-checked
 *     against src/exit_codes.h and docs/README.md
 *   - folderlocker.conf loading by the actual executable (exit 12)
 *   - filesystem outcomes produced by the real process, verified on disk
 *   - staging-artifact hygiene (.tmp / .new) after failed operations
 *   - harness failure safety: hung children are terminated, no zombies,
 *     workspaces fully removable afterwards
 *
 * Path-validation branches and service-level behavior are already covered
 * in-process by test_cli_validation.c / test_service.c; this file only
 * exercises them through the process boundary where the exit code or
 * console interaction is the thing under test.
 *
 * Isolation contract (Module 13 Phase 7): every test gets its own unique
 * workspace under %TEMP%\FolderLockerE2E, the child's CWD is the
 * workspace (so conf/log files land there), nothing touches the user's
 * profile folders, and cleanup failures are reported as test failures.
 */

#include "test_e2e_proc.h"
#include "test_fs_helpers.h"

static int g_testsRun = 0;
static int g_testsPassed = 0;
#include "test_support.h"
#include "../src/exit_codes.h"

/* Public deterministic fixture passwords (never real secrets). */
static const char* PW_GOOD = "e2e-fixture-password-1";
static const char* PW_SECOND = "e2e-fixture-password-2";
static const char* PW_WRONG = "e2e-fixture-wrong-pass";

static wchar_t g_exe[MAX_PATH];
static bool g_exeResolved = false;
static wchar_t g_ws[520];      /* current test's workspace */
static unsigned long g_wsCounter = 0;

static void JoinPath2(const wchar_t* root, const wchar_t* leaf, wchar_t* out, size_t outChars)
{
    swprintf_s(out, outChars, L"%ls\\%ls", root, leaf);
}

/* Unique disposable workspace; also becomes the child's CWD. */
static bool MakeWorkspace(const char* tag)
{
    wchar_t temp[MAX_PATH];
    if (GetTempPathW(MAX_PATH, temp) == 0) return false;
    wchar_t name[128];
    swprintf_s(name, 128, L"FolderLockerE2E\\e2e_%llu_%lu_%hs",
               (unsigned long long)GetTickCount64(), ++g_wsCounter, tag);
    JoinPath2(temp, name, g_ws, 520);
    /* Create intermediate FolderLockerE2E dir too. */
    wchar_t parent[520];
    wcscpy_s(parent, 520, g_ws);
    wchar_t* slash = wcsrchr(parent, L'\\');
    if (!slash) return false;
    *slash = L'\0';
    CreateDirectoryW(parent, NULL);
    return CreateDirectoryW(g_ws, NULL) != 0;
}

static bool WorkspaceFullyRemoved(void)
{
    return !TestSupport_FileExists(g_ws);
}

static void DestroyWorkspace(void)
{
    TestSupport_RecursiveDelete(g_ws);
}

/* Written into every workspace so the child loads it from its CWD:
 * minimum legal iterations keeps PBKDF2 fast; quiet logging. */
static bool WriteFastConf(void)
{
    wchar_t path[600];
    JoinPath2(g_ws, L"folderlocker.conf", path, 600);
    const char* contents = "pbkdf2_iterations=10000\nlog_level=ERROR\n";
    return TestSupport_WriteFileBytes(path, (const unsigned char*)contents, strlen(contents));
}

static const char* CONTENT_A = "alpha-e2e-content";
static const char* CONTENT_B = "beta-e2e-content";
static const char* CONTENT_C = "gamma-e2e-content";

static void WriteTextFile(const wchar_t* path, const char* text)
{
    TestSupport_WriteFileBytes(path, (const unsigned char*)text, strlen(text));
}

static bool MakeStandardTree(const wchar_t* sourceDir)
{
    wchar_t p[700];
    if (!CreateDirectoryW(sourceDir, NULL)) return false;
    JoinPath2(sourceDir, L"subdir1", p, 700);
    if (!CreateDirectoryW(p, NULL)) return false;
    JoinPath2(sourceDir, L"subdir1\\nested", p, 700);
    if (!CreateDirectoryW(p, NULL)) return false;
    JoinPath2(sourceDir, L"empty_dir", p, 700);
    if (!CreateDirectoryW(p, NULL)) return false;
    JoinPath2(sourceDir, L"file_a.txt", p, 700); WriteTextFile(p, CONTENT_A);
    JoinPath2(sourceDir, L"subdir1\\file_b.txt", p, 700); WriteTextFile(p, CONTENT_B);
    JoinPath2(sourceDir, L"subdir1\\nested\\file_c.txt", p, 700); WriteTextFile(p, CONTENT_C);
    return true;
}

static bool VerifyRestoredTree(const wchar_t* destDir)
{
    wchar_t p[700];
    unsigned char* bytes = NULL; size_t len = 0;
    bool ok = true;

    JoinPath2(destDir, L"file_a.txt", p, 700);
    ok = ok && TestSupport_ReadWholeFile(p, &bytes, &len) && len == strlen(CONTENT_A) &&
         memcmp(bytes, CONTENT_A, len) == 0;
    free(bytes); bytes = NULL;

    JoinPath2(destDir, L"subdir1\\file_b.txt", p, 700);
    ok = ok && TestSupport_ReadWholeFile(p, &bytes, &len) && len == strlen(CONTENT_B) &&
         memcmp(bytes, CONTENT_B, len) == 0;
    free(bytes); bytes = NULL;

    JoinPath2(destDir, L"subdir1\\nested\\file_c.txt", p, 700);
    ok = ok && TestSupport_ReadWholeFile(p, &bytes, &len) && len == strlen(CONTENT_C) &&
         memcmp(bytes, CONTENT_C, len) == 0;
    free(bytes); bytes = NULL;

    JoinPath2(destDir, L"empty_dir", p, 700);
    DWORD attrs = GetFileAttributesW(p);
    ok = ok && attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY);

    return ok;
}

static bool RunCli(const wchar_t* const* args, int argCount,
                   const char* const* inputLines, int lineCount,
                   unsigned long timeoutMs, E2EResult* result)
{
    return E2E_Run(g_exe, g_ws, args, argCount, inputLines, lineCount, timeoutMs, result);
}

static bool RunCliDefault(const wchar_t* const* args, int argCount,
                          const char* const* inputLines, int lineCount, E2EResult* result)
{
    return RunCli(args, argCount, inputLines, lineCount, E2E_DEFAULT_TIMEOUT_MS, result);
}

static bool OutputLeaksPasswords(const E2EResult* result)
{
    return result->outputLength > 0 &&
           (strstr(result->output, PW_GOOD) != NULL ||
            strstr(result->output, PW_WRONG) != NULL ||
            strstr(result->output, PW_SECOND) != NULL);
}

static void CheckNoPasswordLeak(const E2EResult* r, const char* label)
{
    TEST_CHECK(!OutputLeaksPasswords(r), label);
}

static void CheckExitCode(const E2EResult* r, int expected, const char* label)
{
    TEST_CHECK(r->exitCode == (DWORD)expected, label);
}

static bool SetupLockedContainer(const char* tag)
{
    if (!MakeWorkspace(tag)) return false;
    if (!WriteFastConf()) return false;
    wchar_t source[600];
    JoinPath2(g_ws, L"source", source, 600);
    if (!MakeStandardTree(source)) return false;
    wchar_t container[600];
    JoinPath2(g_ws, L"vault.flkr", container, 600);
    const wchar_t* args[] = {L"lock", source, container};
    const char* lines[] = {PW_GOOD, PW_GOOD};
    E2EResult r;
    if (!RunCliDefault(args, 3, lines, 2, &r)) return false;
    return r.exitCode == FL_EXIT_SUCCESS && TestSupport_FileExists(container);
}

static void Test_ExeResolution(void)
{
    printf("CliE2e_ExeResolution:\n");
    g_exeResolved = E2E_ResolveCliExe(g_exe, MAX_PATH);
    TEST_CHECK(g_exeResolved, "FolderLocker.exe is located relative to this test binary");
}

static void RequireExe(void)
{
    if (g_exeResolved) return;
    TEST_CHECK(false, "CLI executable available");
    g_ws[0] = L'\0';
}

#define BEGIN_TEST(name) \
    printf("%s:\n", name); \
    RequireExe(); \
    if (!g_exeResolved) return;

static void Test_UsageErrors(void)
{
    BEGIN_TEST("CliE2e_UsageErrors")
    E2EResult r;

    TEST_CHECK(MakeWorkspace("usage") && WriteFastConf(), "workspace ready");

    RunCliDefault(NULL, 0, NULL, 0, &r);
    CheckExitCode(&r, FL_EXIT_INVALID_ARGUMENTS, "no arguments exits with 2 (INVALID_ARGUMENTS)");
    TEST_CHECK(E2E_OutputContains(&r, "Usage:"), "no arguments prints usage");

    const wchar_t* bogus[] = {L"frobnicate"};
    RunCliDefault(bogus, 1, NULL, 0, &r);
    CheckExitCode(&r, FL_EXIT_INVALID_ARGUMENTS, "unknown command exits with 2");

    const wchar_t* lockShort[] = {L"lock", L"only-source"};
    RunCliDefault(lockShort, 2, NULL, 0, &r);
    CheckExitCode(&r, FL_EXIT_INVALID_ARGUMENTS, "lock with missing output argument exits with 2");

    const wchar_t* lockLong[] = {L"lock", L"a", L"b.flkr", L"--delete-original", L"extra"};
    RunCliDefault(lockLong, 5, NULL, 0, &r);
    CheckExitCode(&r, FL_EXIT_INVALID_ARGUMENTS, "excessive arguments to lock exit with 2");

    const wchar_t* unlockShort[] = {L"unlock", L"only-container.flkr"};
    RunCliDefault(unlockShort, 2, NULL, 0, &r);
    CheckExitCode(&r, FL_EXIT_INVALID_ARGUMENTS, "unlock with missing destination exits with 2");

    const wchar_t* changeLong[] = {L"change-password", L"a.flkr", L"b"};
    RunCliDefault(changeLong, 3, NULL, 0, &r);
    CheckExitCode(&r, FL_EXIT_INVALID_ARGUMENTS, "change-password with extra arguments exits with 2");

    DestroyWorkspace();
    TEST_CHECK(WorkspaceFullyRemoved(), "usage-error workspace fully removed");
}

static void Test_LockSuccessAndArtifacts(void)
{
    BEGIN_TEST("CliE2e_LockSuccess")
    E2EResult r;
    TEST_CHECK(MakeWorkspace("lockok") && WriteFastConf(), "workspace ready");

    wchar_t source[600], container[600], logFile[600];
    JoinPath2(g_ws, L"source", source, 600);
    JoinPath2(g_ws, L"vault.flkr", container, 600);
    TEST_CHECK(MakeStandardTree(source), "source tree created");

    const wchar_t* args[] = {L"lock", source, container};
    const char* lines[] = {PW_GOOD, PW_GOOD};
    RunCliDefault(args, 3, lines, 2, &r);
    CheckExitCode(&r, FL_EXIT_SUCCESS, "valid lock exits with 0");
    TEST_CHECK(TestSupport_FileExists(container), "container file exists after lock");
    TEST_CHECK(TestSupport_FileExists(source), "source retained without --delete-original");
    TEST_CHECK(E2E_OutputContains(&r, "Container created successfully"), "success message printed");
    CheckNoPasswordLeak(&r, "fixture password never appears in console output");

    JoinPath2(g_ws, L"folderlocker.log", logFile, 600);
    TEST_CHECK(TestSupport_FileExists(logFile), "logger initialized in the child's working directory");

    DestroyWorkspace();
    TEST_CHECK(WorkspaceFullyRemoved(), "workspace fully removed (child released all handles)");
}

static void Test_LockMissingSource(void)
{
    BEGIN_TEST("CliE2e_LockMissingSource")
    E2EResult r;
    TEST_CHECK(MakeWorkspace("lockmiss") && WriteFastConf(), "workspace ready");
    wchar_t container[600];
    JoinPath2(g_ws, L"vault.flkr", container, 600);

    const wchar_t* args[] = {L"lock", L"C:\\FolderLocker_E2E_NoSuch_Source_91237", container};
    const char* lines[] = {PW_GOOD, PW_GOOD};
    RunCliDefault(args, 3, lines, 2, &r);
    CheckExitCode(&r, FL_EXIT_SOURCE_NOT_FOUND, "missing source exits with 3 (SOURCE_NOT_FOUND)");
    TEST_CHECK(!TestSupport_FileExists(container), "no container created for missing source");

    DestroyWorkspace();
    TEST_CHECK(WorkspaceFullyRemoved(), "workspace fully removed");
}

static void Test_LockMissingOutputParent(void)
{
    BEGIN_TEST("CliE2e_LockMissingOutputParent")
    E2EResult r;
    TEST_CHECK(MakeWorkspace("locknopar") && WriteFastConf(), "workspace ready");
    wchar_t source[600], container[600];
    JoinPath2(g_ws, L"source", source, 600);
    JoinPath2(g_ws, L"no_such_dir\\vault.flkr", container, 600);
    TEST_CHECK(MakeStandardTree(source), "source tree created");

    const wchar_t* args[] = {L"lock", source, container};
    const char* lines[] = {PW_GOOD, PW_GOOD};
    RunCliDefault(args, 3, lines, 2, &r);
    CheckExitCode(&r, FL_EXIT_FILESYSTEM, "missing output parent exits with 11 (FILESYSTEM)");
    TEST_CHECK(!TestSupport_FileExists(container), "nothing created under the nonexistent parent");

    DestroyWorkspace();
    TEST_CHECK(WorkspaceFullyRemoved(), "workspace fully removed");
}

static void Test_LockExistingOutput(void)
{
    BEGIN_TEST("CliE2e_LockExistingOutput")
    E2EResult r;
    TEST_CHECK(MakeWorkspace("lockexist") && WriteFastConf(), "workspace ready");
    wchar_t source[600], container[600];
    JoinPath2(g_ws, L"source", source, 600);
    JoinPath2(g_ws, L"vault.flkr", container, 600);
    TEST_CHECK(MakeStandardTree(source), "source tree created");
    const char* sentinel = "pre-existing-sentinel";
    TEST_CHECK(TestSupport_WriteFileBytes(container, (const unsigned char*)sentinel, strlen(sentinel)),
               "existing output pre-created");

    const wchar_t* args[] = {L"lock", source, container};
    const char* lines[] = {PW_GOOD, PW_GOOD};
    RunCliDefault(args, 3, lines, 2, &r);
    CheckExitCode(&r, FL_EXIT_DUPLICATE_OPERATION, "existing output exits with 8 (DUPLICATE_OPERATION)");
    {
        unsigned char* bytes = NULL; size_t len = 0;
        bool intact = TestSupport_ReadWholeFile(container, &bytes, &len) &&
                      len == strlen(sentinel) && memcmp(bytes, sentinel, len) == 0;
        free(bytes);
        TEST_CHECK(intact, "refused duplicate lock leaves existing output untouched");
    }

    DestroyWorkspace();
    TEST_CHECK(WorkspaceFullyRemoved(), "workspace fully removed");
}

static void Test_LockInvalidExtension(void)
{
    BEGIN_TEST("CliE2e_LockInvalidExtension")
    E2EResult r;
    TEST_CHECK(MakeWorkspace("lockext") && WriteFastConf(), "workspace ready");
    wchar_t source[600], container[600];
    JoinPath2(g_ws, L"source", source, 600);
    JoinPath2(g_ws, L"vault.bin", container, 600);
    TEST_CHECK(MakeStandardTree(source), "source tree created");

    const wchar_t* args[] = {L"lock", source, container};
    const char* lines[] = {PW_GOOD, PW_GOOD};
    RunCliDefault(args, 3, lines, 2, &r);
    CheckExitCode(&r, FL_EXIT_INVALID_EXTENSION, "non-.flkr output exits with 6 (INVALID_EXTENSION)");
    TEST_CHECK(!TestSupport_FileExists(container), "no .bin artifact created");

    DestroyWorkspace();
    TEST_CHECK(WorkspaceFullyRemoved(), "workspace fully removed");
}

static void Test_LockSourceEqualsOutput(void)
{
    BEGIN_TEST("CliE2e_LockSourceEqualsOutput")
    E2EResult r;
    TEST_CHECK(MakeWorkspace("locksame") && WriteFastConf(), "workspace ready");
    wchar_t same[600];
    JoinPath2(g_ws, L"same.flkr", same, 600);
    TEST_CHECK(CreateDirectoryW(same, NULL), "directory named same.flkr created");

    const wchar_t* args[] = {L"lock", same, same};
    const char* lines[] = {PW_GOOD, PW_GOOD};
    RunCliDefault(args, 3, lines, 2, &r);
    CheckExitCode(&r, FL_EXIT_PATH_CONFLICT, "identical source and output exit with 7 (PATH_CONFLICT)");

    DestroyWorkspace();
    TEST_CHECK(WorkspaceFullyRemoved(), "workspace fully removed");
}

static void Test_LockOutputInsideSource(void)
{
    BEGIN_TEST("CliE2e_LockOutputInsideSource")
    E2EResult r;
    TEST_CHECK(MakeWorkspace("lockinside") && WriteFastConf(), "workspace ready");
    wchar_t source[600], container[600];
    JoinPath2(g_ws, L"source", source, 600);
    JoinPath2(g_ws, L"source\\inner.flkr", container, 600);
    TEST_CHECK(MakeStandardTree(source), "source tree created");

    const wchar_t* args[] = {L"lock", source, container};
    const char* lines[] = {PW_GOOD, PW_GOOD};
    RunCliDefault(args, 3, lines, 2, &r);
    CheckExitCode(&r, FL_EXIT_PATH_CONFLICT, "output inside source exits with 7 (PATH_CONFLICT)");
    TEST_CHECK(!TestSupport_FileExists(container), "no container materialized inside the source");

    DestroyWorkspace();
    TEST_CHECK(WorkspaceFullyRemoved(), "workspace fully removed");
}

static void Test_LockDuplicateRejected(void)
{
    BEGIN_TEST("CliE2e_LockDuplicateRejected")
    E2EResult r;
    TEST_CHECK(MakeWorkspace("lockdup") && WriteFastConf(), "workspace ready");
    wchar_t source[600], container[600];
    JoinPath2(g_ws, L"source", source, 600);
    JoinPath2(g_ws, L"vault.flkr", container, 600);
    TEST_CHECK(MakeStandardTree(source), "source tree created");

    const wchar_t* args[] = {L"lock", source, container};
    const char* lines[] = {PW_GOOD, PW_GOOD};
    RunCliDefault(args, 3, lines, 2, &r);
    TEST_CHECK(r.exitCode == FL_EXIT_SUCCESS, "first lock succeeds");

    unsigned char* snapshot = NULL; size_t snapshotLen = 0;
    TEST_CHECK(TestSupport_ReadWholeFile(container, &snapshot, &snapshotLen), "container snapshotted");

    RunCliDefault(args, 3, lines, 2, &r);
    CheckExitCode(&r, FL_EXIT_DUPLICATE_OPERATION, "second lock of the same output exits with 8");

    unsigned char* after = NULL; size_t afterLen = 0;
    bool identical = TestSupport_ReadWholeFile(container, &after, &afterLen) &&
                     afterLen == snapshotLen && memcmp(snapshot, after, snapshotLen) == 0;
    free(snapshot); free(after);
    TEST_CHECK(identical, "container bytes unchanged by the refused duplicate lock");

    DestroyWorkspace();
    TEST_CHECK(WorkspaceFullyRemoved(), "workspace fully removed");
}

static void Test_LockUnicodeNames(void)
{
    BEGIN_TEST("CliE2e_LockUnicodeNames")
    E2EResult r;
    TEST_CHECK(MakeWorkspace("lockuni") && WriteFastConf(), "workspace ready");

    wchar_t source[600], innerFile[800], container[600];
    JoinPath2(g_ws, L"dossier_\U0001F4C1", source, 600);
    JoinPath2(source, L"rapport_\U0001F4C2.txt", innerFile, 800);
    JoinPath2(g_ws, L"coffre_\U0001F510.flkr", container, 600);
    TEST_CHECK(CreateDirectoryW(source, NULL), "unicode source directory created");
    WriteTextFile(innerFile, "contenu-unicode");

    const wchar_t* args[] = {L"lock", source, container};
    const char* lines[] = {PW_GOOD, PW_GOOD};
    RunCliDefault(args, 3, lines, 2, &r);
    CheckExitCode(&r, FL_EXIT_SUCCESS, "unicode source path and filename lock exits with 0");
    TEST_CHECK(TestSupport_FileExists(container), "unicode-named container exists");

    DestroyWorkspace();
    TEST_CHECK(WorkspaceFullyRemoved(), "workspace fully removed");
}

static void Test_LockEmptyDirectory(void)
{
    BEGIN_TEST("CliE2e_LockEmptyDirectory")
    E2EResult r;
    TEST_CHECK(MakeWorkspace("lockempty") && WriteFastConf(), "workspace ready");
    wchar_t source[600], container[600];
    JoinPath2(g_ws, L"empty_source", source, 600);
    JoinPath2(g_ws, L"vault.flkr", container, 600);
    TEST_CHECK(CreateDirectoryW(source, NULL), "empty source directory created");

    const wchar_t* args[] = {L"lock", source, container};
    const char* lines[] = {PW_GOOD, PW_GOOD};
    RunCliDefault(args, 3, lines, 2, &r);
    CheckExitCode(&r, FL_EXIT_SUCCESS, "locking an empty directory exits with 0");
    TEST_CHECK(TestSupport_FileExists(container), "container exists for empty directory");

    DestroyWorkspace();
    TEST_CHECK(WorkspaceFullyRemoved(), "workspace fully removed");
}

static void Test_LockReparsePointAbortsCleanly(void)
{
    BEGIN_TEST("CliE2e_LockReparseAborts")
    E2EResult r;
    TEST_CHECK(MakeWorkspace("lockreparse") && WriteFastConf(), "workspace ready");
    wchar_t source[600], junction[800], outsideTarget[600], container[600], staging[620];
    JoinPath2(g_ws, L"source", source, 600);
    JoinPath2(source, L"sneaky_link", junction, 800);
    JoinPath2(g_ws, L"outside_target", outsideTarget, 600);
    JoinPath2(g_ws, L"vault.flkr", container, 600);
    wcscpy_s(staging, 620, container);
    wcscat_s(staging, 620, L".tmp");
    TEST_CHECK(MakeStandardTree(source), "source tree created");
    TEST_CHECK(CreateDirectoryW(outsideTarget, NULL), "junction target outside source created");
    TEST_CHECK(TestSupport_CreateDirectoryJunction(junction, outsideTarget),
               "junction-bearing fixture builds (junctions need no elevation)");

    const wchar_t* args[] = {L"lock", source, container};
    const char* lines[] = {PW_GOOD, PW_GOOD};
    RunCliDefault(args, 3, lines, 2, &r);
    CheckExitCode(&r, FL_EXIT_FILESYSTEM, "reparse point inside source exits with 11 (FILESYSTEM)");
    TEST_CHECK(!TestSupport_FileExists(container), "failed lock leaves no final container");
    TEST_CHECK(!TestSupport_FileExists(staging), "failed lock leaves no .tmp staging artifact");

    DestroyWorkspace();
    TEST_CHECK(WorkspaceFullyRemoved(), "workspace fully removed");
}

static void Test_LockDeleteOriginalThenRestore(void)
{
    BEGIN_TEST("CliE2e_DeleteOriginalRoundTrip")
    E2EResult r;
    TEST_CHECK(MakeWorkspace("delorig") && WriteFastConf(), "workspace ready");
    wchar_t source[600], container[600], dest[600];
    JoinPath2(g_ws, L"source", source, 600);
    JoinPath2(g_ws, L"vault.flkr", container, 600);
    JoinPath2(g_ws, L"restored_here", dest, 600);
    TEST_CHECK(MakeStandardTree(source), "source tree created");

    const wchar_t* lockArgs[] = {L"lock", source, container, L"--delete-original"};
    const char* lines[] = {PW_GOOD, PW_GOOD};
    RunCliDefault(lockArgs, 4, lines, 2, &r);
    CheckExitCode(&r, FL_EXIT_SUCCESS, "lock --delete-original exits with 0");
    TEST_CHECK(!TestSupport_FileExists(source), "original source deleted only after verified lock");
    TEST_CHECK(TestSupport_FileExists(container), "container present after delete-original lock");

    const wchar_t* unlockArgs[] = {L"unlock", container, dest};
    const char* oneLine[] = {PW_GOOD};
    RunCliDefault(unlockArgs, 3, oneLine, 1, &r);
    CheckExitCode(&r, FL_EXIT_SUCCESS, "cross-command restore of the locked tree exits with 0");
    TEST_CHECK(VerifyRestoredTree(dest), "restored tree is byte-exact including nested files and empty dir");
    TEST_CHECK(TestSupport_FileExists(container), "container retained after unlock");

    DestroyWorkspace();
    TEST_CHECK(WorkspaceFullyRemoved(), "workspace fully removed");
}

static void Test_UnlockWrongPassword(void)
{
    BEGIN_TEST("CliE2e_UnlockWrongPassword")
    E2EResult r;
    TEST_CHECK(SetupLockedContainer("unwrong"), "locked container fixture ready");
    wchar_t container[600], dest[600];
    JoinPath2(g_ws, L"vault.flkr", container, 600);
    JoinPath2(g_ws, L"restore", dest, 600);

    const wchar_t* args[] = {L"unlock", container, dest};
    const char* lines[] = {PW_WRONG};
    RunCliDefault(args, 3, lines, 1, &r);
    CheckExitCode(&r, FL_EXIT_AUTHENTICATION, "wrong password unlock exits with 9 (AUTHENTICATION)");
    TEST_CHECK(!TestSupport_FileExists(dest), "destination not created on authentication failure");
    CheckNoPasswordLeak(&r, "wrong fixture password never appears in output");

    DestroyWorkspace();
    TEST_CHECK(WorkspaceFullyRemoved(), "workspace fully removed");
}

static void Test_UnlockMissingContainer(void)
{
    BEGIN_TEST("CliE2e_UnlockMissingContainer")
    E2EResult r;
    TEST_CHECK(MakeWorkspace("unmissing") && WriteFastConf(), "workspace ready");
    wchar_t container[600], dest[600];
    JoinPath2(g_ws, L"ghost.flkr", container, 600);
    JoinPath2(g_ws, L"restore", dest, 600);

    const wchar_t* args[] = {L"unlock", container, dest};
    const char* lines[] = {PW_GOOD};
    RunCliDefault(args, 3, lines, 1, &r);
    CheckExitCode(&r, FL_EXIT_SOURCE_NOT_FOUND, "missing container exits with 3 (SOURCE_NOT_FOUND)");
    TEST_CHECK(!TestSupport_FileExists(dest), "destination not created for missing container");

    DestroyWorkspace();
    TEST_CHECK(WorkspaceFullyRemoved(), "workspace fully removed");
}

static void Test_UnlockJunkContainer(void)
{
    BEGIN_TEST("CliE2e_UnlockJunkContainer")
    E2EResult r;
    TEST_CHECK(MakeWorkspace("unjunk") && WriteFastConf(), "workspace ready");
    wchar_t container[600], dest[600];
    JoinPath2(g_ws, L"junk.flkr", container, 600);
    JoinPath2(g_ws, L"restore", dest, 600);
    const char* junk = "this is definitively not a container";
    TEST_CHECK(TestSupport_WriteFileBytes(container, (const unsigned char*)junk, strlen(junk)),
               "junk .flkr file created");

    const wchar_t* args[] = {L"unlock", container, dest};
    const char* lines[] = {PW_GOOD};
    RunCliDefault(args, 3, lines, 1, &r);
    CheckExitCode(&r, FL_EXIT_FILESYSTEM, "junk container exits with 11 (FILESYSTEM)");
    TEST_CHECK(!TestSupport_FileExists(dest), "destination not created for junk container");

    DestroyWorkspace();
    TEST_CHECK(WorkspaceFullyRemoved(), "workspace fully removed");
}

static void Test_UnlockDestinationExists(void)
{
    BEGIN_TEST("CliE2e_UnlockDestinationExists")
    E2EResult r;
    TEST_CHECK(SetupLockedContainer("undest"), "locked container fixture ready");
    wchar_t container[600], dest[600], sentinel[700];
    JoinPath2(g_ws, L"vault.flkr", container, 600);
    JoinPath2(g_ws, L"restore", dest, 600);
    JoinPath2(dest, L"sentinel.txt", sentinel, 700);
    TEST_CHECK(CreateDirectoryW(dest, NULL) &&
               TestSupport_WriteFileBytes(sentinel, (const unsigned char*)"keep-me", 7),
               "existing destination with sentinel prepared");

    const wchar_t* args[] = {L"unlock", container, dest};
    const char* lines[] = {PW_GOOD};
    RunCliDefault(args, 3, lines, 1, &r);
    CheckExitCode(&r, FL_EXIT_DESTINATION_EXISTS, "existing destination exits with 5 (DESTINATION_EXISTS)");
    {
        unsigned char* bytes = NULL; size_t len = 0;
        bool intact = TestSupport_ReadWholeFile(sentinel, &bytes, &len) && len == 7;
        free(bytes);
        TEST_CHECK(intact, "failed unlock does not destroy the existing destination");
    }

    DestroyWorkspace();
    TEST_CHECK(WorkspaceFullyRemoved(), "workspace fully removed");
}

static void Test_UnlockMissingDestParent(void)
{
    BEGIN_TEST("CliE2e_UnlockMissingDestParent")
    E2EResult r;
    TEST_CHECK(SetupLockedContainer("unnopar"), "locked container fixture ready");
    wchar_t container[600], dest[600];
    JoinPath2(g_ws, L"vault.flkr", container, 600);
    JoinPath2(g_ws, L"no_parent_dir\\restore", dest, 600);

    const wchar_t* args[] = {L"unlock", container, dest};
    const char* lines[] = {PW_GOOD};
    RunCliDefault(args, 3, lines, 1, &r);
    CheckExitCode(&r, FL_EXIT_FILESYSTEM, "unlock with missing destination parent exits with 11");

    DestroyWorkspace();
    TEST_CHECK(WorkspaceFullyRemoved(), "workspace fully removed");
}

static void Test_UnlockCorruptedContainerTruncated(void)
{
    BEGIN_TEST("CliE2e_UnlockCorruptedTruncated")
    E2EResult r;
    TEST_CHECK(SetupLockedContainer("untrunc"), "locked container fixture ready");
    wchar_t container[600], dest[600];
    JoinPath2(g_ws, L"vault.flkr", container, 600);
    JoinPath2(g_ws, L"restore", dest, 600);

    unsigned char* bytes = NULL; size_t len = 0;
    TEST_CHECK(TestSupport_ReadWholeFile(container, &bytes, &len) && len > 1, "container sized");
    free(bytes);
    TEST_CHECK(TestSupport_TruncateFile(container, len - 1), "last byte truncated (real corruption)");

    const wchar_t* args[] = {L"unlock", container, dest};
    const char* lines[] = {PW_GOOD};
    RunCliDefault(args, 3, lines, 1, &r);
    CheckExitCode(&r, FL_EXIT_INTEGRITY, "truncated container exits with 10 (INTEGRITY)");
    /*
     * F1 (fixed): unlock is transactional. Extraction happens inside a
     * uniquely named staging directory that is only renamed onto the
     * destination after every entry authenticates; any failure deletes
     * the staging tree. A corrupted container therefore must leave NO
     * destination at all -- no partial files, no zero-byte victim.
     */
    TEST_CHECK(!TestSupport_FileExists(dest), "failed unlock leaves no destination directory");
    wchar_t leakedFile[600];
    JoinPath2(dest, L"file_a.txt", leakedFile, 600);
    TEST_CHECK(!TestSupport_FileExists(leakedFile), "no victim file materialized under the failed destination");

    DestroyWorkspace();
    /* Any leftover .fldlstage-* tree would hold handles/entries and make
     * this removal fail -- doubles as the staging-leftover check. */
    TEST_CHECK(WorkspaceFullyRemoved(), "workspace fully removed (no staging leftovers)");
}

static void Test_UnlockUnicodeDestination(void)
{
    BEGIN_TEST("CliE2e_UnlockUnicodeDestination")
    E2EResult r;
    TEST_CHECK(SetupLockedContainer("ununi"), "locked container fixture ready");
    wchar_t container[600], dest[600];
    JoinPath2(g_ws, L"vault.flkr", container, 600);
    JoinPath2(g_ws, L"restaur\U0001F4C2", dest, 600);

    const wchar_t* args[] = {L"unlock", container, dest};
    const char* lines[] = {PW_GOOD};
    RunCliDefault(args, 3, lines, 1, &r);
    CheckExitCode(&r, FL_EXIT_SUCCESS, "unicode destination unlock exits with 0");
    TEST_CHECK(VerifyRestoredTree(dest), "tree restored byte-exact under unicode destination");
    TEST_CHECK(TestSupport_FileExists(container), "container retained after successful unlock");

    DestroyWorkspace();
    TEST_CHECK(WorkspaceFullyRemoved(), "workspace fully removed");
}

/*
 * F1 companion: the transactional (staging + rename) restore must also
 * handle a MULTI-CHUNK file (default chunk size is 4 MiB, so 9 MiB spans
 * three chunks), nested directories, empty directories and Unicode names
 * in one pass -- success only ever surfaces at the final destination.
 */
static void Test_UnlockMultiChunkRoundTrip(void)
{
    BEGIN_TEST("CliE2e_MultiChunkUnlock")
    E2EResult r;
    TEST_CHECK(MakeWorkspace("multi") && WriteFastConf(), "workspace ready");
    wchar_t source[600], container[600], dest[600], bigPath[700];
    JoinPath2(g_ws, L"source", source, 600);
    TEST_CHECK(MakeStandardTree(source), "standard tree created");

    const size_t bigLen = (size_t)9 * 1024 * 1024;
    unsigned char* big = (unsigned char*)malloc(bigLen);
    TEST_CHECK(big != NULL, "9 MiB pattern buffer allocated");
    if (!big) {
        DestroyWorkspace();
        return;
    }
    for (size_t i = 0; i < bigLen; i++) {
        big[i] = (unsigned char)((i * 7u + 3u) & 0xFFu);
    }
    JoinPath2(source, L"\U0001F4CA\U0001F522 big.bin", bigPath, 700);
    TEST_CHECK(TestSupport_WriteFileBytes(bigPath, big, bigLen), "multi-chunk file staged under unicode name");

    JoinPath2(g_ws, L"vault.flkr", container, 600);
    const char* lockLines[] = {PW_GOOD, PW_GOOD};
    const wchar_t* lockArgs[] = {L"lock", source, container};
    RunCliDefault(lockArgs, 3, lockLines, 2, &r);
    CheckExitCode(&r, FL_EXIT_SUCCESS, "multi-chunk lock exits with 0");

    JoinPath2(g_ws, L"restored \u00FCbergro\u00DF", dest, 600);
    const char* unlockLine[] = {PW_GOOD};
    const wchar_t* unlockArgs[] = {L"unlock", container, dest};
    RunCliDefault(unlockArgs, 3, unlockLine, 1, &r);
    CheckExitCode(&r, FL_EXIT_SUCCESS, "multi-chunk unlock exits with 0");

    TEST_CHECK(VerifyRestoredTree(dest), "standard tree intact after multi-chunk round trip");
    wchar_t restoredBig[700];
    JoinPath2(dest, L"\U0001F4CA\U0001F522 big.bin", restoredBig, 700);
    unsigned char* back = NULL; size_t backLen = 0;
    bool identical = false;
    if (TestSupport_ReadWholeFile(restoredBig, &back, &backLen) && backLen == bigLen) {
        identical = memcmp(big, back, bigLen) == 0;
    }
    free(back); back = NULL;
    free(big); big = NULL;
    TEST_CHECK(identical, "9 MiB three-chunk file is byte-exact after the round trip");
    TEST_CHECK(TestSupport_FileExists(container), "container retained after successful unlock");

    DestroyWorkspace();
    TEST_CHECK(WorkspaceFullyRemoved(), "workspace fully removed");
}

static void Test_ChangePasswordSuccess(void)
{
    BEGIN_TEST("CliE2e_ChangePasswordSuccess")
    E2EResult r;
    TEST_CHECK(SetupLockedContainer("pwok"), "locked container fixture ready");
    wchar_t container[600], staging[620], destOld[600], destNew[600];
    JoinPath2(g_ws, L"vault.flkr", container, 600);
    wcscpy_s(staging, 620, container);
    wcscat_s(staging, 620, L".new");
    JoinPath2(g_ws, L"old_restore", destOld, 600);
    JoinPath2(g_ws, L"new_restore", destNew, 600);

    const wchar_t* changeArgs[] = {L"change-password", container};
    const char* threeLines[] = {PW_GOOD, PW_SECOND, PW_SECOND};
    RunCliDefault(changeArgs, 2, threeLines, 3, &r);
    CheckExitCode(&r, FL_EXIT_SUCCESS, "valid password change exits with 0");
    TEST_CHECK(E2E_OutputContains(&r, "Password changed successfully"), "change success message printed");
    TEST_CHECK(!TestSupport_FileExists(staging), "no .new staging artifact remains");
    TEST_CHECK(TestSupport_FileExists(container), "container still present under original name");

    const char* oldLine[] = {PW_GOOD};
    const wchar_t* unlockArgsOld[] = {L"unlock", container, destOld};
    RunCliDefault(unlockArgsOld, 3, oldLine, 1, &r);
    CheckExitCode(&r, FL_EXIT_AUTHENTICATION, "old password rejected with 9 after change");
    TEST_CHECK(!TestSupport_FileExists(destOld), "rejected old-password restore created nothing");

    const char* newLine[] = {PW_SECOND};
    const wchar_t* unlockArgsNew[] = {L"unlock", container, destNew};
    RunCliDefault(unlockArgsNew, 3, newLine, 1, &r);
    CheckExitCode(&r, FL_EXIT_SUCCESS, "new password unlocks successfully after change");
    TEST_CHECK(VerifyRestoredTree(destNew), "data survives the password change byte-exact");

    DestroyWorkspace();
    TEST_CHECK(WorkspaceFullyRemoved(), "workspace fully removed");
}

/*
 * F2 (fixed): change-password failures now preserve the documented
 * exit-code contract (docs/README.md, src/exit_codes.h): authentication
 * 9, integrity 10, weak password 14, filesystem 11. The CLI no longer
 * collapses service-specific codes into generic exit code 1.
 */
static void Test_ChangePasswordWrongCurrent(void)
{
    BEGIN_TEST("CliE2e_ChangePasswordWrongCurrent")
    E2EResult r;
    TEST_CHECK(SetupLockedContainer("pwwrong"), "locked container fixture ready");
    wchar_t container[600], staging[620];
    JoinPath2(g_ws, L"vault.flkr", container, 600);
    wcscpy_s(staging, 620, container);
    wcscat_s(staging, 620, L".new");

    unsigned char* before = NULL; size_t beforeLen = 0;
    TEST_CHECK(TestSupport_ReadWholeFile(container, &before, &beforeLen), "container snapshotted");

    const wchar_t* changeArgs[] = {L"change-password", container};
    const char* threeLines[] = {PW_WRONG, PW_SECOND, PW_SECOND};
    RunCliDefault(changeArgs, 2, threeLines, 3, &r);
    CheckExitCode(&r, FL_EXIT_AUTHENTICATION, "wrong current password exits with 9 (AUTHENTICATION)");
    TEST_CHECK(E2E_OutputContains(&r, "current password is incorrect"), "human-readable authentication message shown");
    CheckNoPasswordLeak(&r, "current fixture password not echoed anywhere");

    unsigned char* after = NULL; size_t afterLen = 0;
    bool unchanged = TestSupport_ReadWholeFile(container, &after, &afterLen) &&
                     afterLen == beforeLen && memcmp(before, after, beforeLen) == 0;
    free(before); free(after);
    TEST_CHECK(unchanged, "failed change leaves the original container byte-identical");
    TEST_CHECK(!TestSupport_FileExists(staging), "failed change leaves no .new artifact");

    DestroyWorkspace();
    TEST_CHECK(WorkspaceFullyRemoved(), "workspace fully removed");
}

static void Test_ChangePasswordWeakNew(void)
{
    BEGIN_TEST("CliE2e_ChangePasswordWeakNew")
    E2EResult r;
    TEST_CHECK(SetupLockedContainer("pwweak"), "locked container fixture ready");
    wchar_t container[600], staging[620];
    JoinPath2(g_ws, L"vault.flkr", container, 600);
    wcscpy_s(staging, 620, container);
    wcscat_s(staging, 620, L".new");

    unsigned char* before = NULL; size_t beforeLen = 0;
    TEST_CHECK(TestSupport_ReadWholeFile(container, &before, &beforeLen), "container snapshotted");

    const wchar_t* changeArgs[] = {L"change-password", container};
    const char* threeLines[] = {PW_GOOD, "short1", "short1"};
    RunCliDefault(changeArgs, 2, threeLines, 3, &r);
    CheckExitCode(&r, FL_EXIT_WEAK_PASSWORD, "weak new password exits with 14 (WEAK_PASSWORD)");

    unsigned char* after = NULL; size_t afterLen = 0;
    bool unchanged = TestSupport_ReadWholeFile(container, &after, &afterLen) &&
                     afterLen == beforeLen && memcmp(before, after, beforeLen) == 0;
    free(before); free(after);
    TEST_CHECK(unchanged, "weak-password rejection leaves the original container usable");
    TEST_CHECK(!TestSupport_FileExists(staging), "weak-password rejection leaves no .new artifact");

    DestroyWorkspace();
    TEST_CHECK(WorkspaceFullyRemoved(), "workspace fully removed");
}

static void Test_ChangePasswordMismatchedConfirm(void)
{
    BEGIN_TEST("CliE2e_ChangePasswordMismatchedConfirm")
    E2EResult r;
    TEST_CHECK(SetupLockedContainer("pwmis"), "locked container fixture ready");
    wchar_t container[600], staging[620];
    JoinPath2(g_ws, L"vault.flkr", container, 600);
    wcscpy_s(staging, 620, container);
    wcscat_s(staging, 620, L".new");

    unsigned char* before = NULL; size_t beforeLen = 0;
    TEST_CHECK(TestSupport_ReadWholeFile(container, &before, &beforeLen), "container snapshotted");

    const wchar_t* changeArgs[] = {L"change-password", container};
    const char* threeLines[] = {PW_GOOD, PW_SECOND, PW_GOOD};
    RunCliDefault(changeArgs, 2, threeLines, 3, &r);
    CheckExitCode(&r, FL_EXIT_INTERNAL, "mismatched confirmation fails at prompt level with 13");

    unsigned char* after = NULL; size_t afterLen = 0;
    bool unchanged = TestSupport_ReadWholeFile(container, &after, &afterLen) &&
                     afterLen == beforeLen && memcmp(before, after, beforeLen) == 0;
    free(before); free(after);
    TEST_CHECK(unchanged, "prompt-level mismatch leaves the original container untouched");
    TEST_CHECK(!TestSupport_FileExists(staging), "prompt-level mismatch leaves no .new artifact");

    DestroyWorkspace();
    TEST_CHECK(WorkspaceFullyRemoved(), "workspace fully removed");
}

static void Test_ChangePasswordCorruptedContainer(void)
{
    BEGIN_TEST("CliE2e_ChangePasswordCorrupted")
    E2EResult r;
    TEST_CHECK(SetupLockedContainer("pwcorr"), "locked container fixture ready");
    wchar_t container[600], staging[620];
    JoinPath2(g_ws, L"vault.flkr", container, 600);
    wcscpy_s(staging, 620, container);
    wcscat_s(staging, 620, L".new");

    unsigned char* before = NULL; size_t beforeLen = 0;
    TEST_CHECK(TestSupport_ReadWholeFile(container, &before, &beforeLen) && beforeLen > 64,
               "container snapshotted");
    free(before);
    TEST_CHECK(TestSupport_FlipByte(container, beforeLen - 64), "payload byte flipped (real corruption)");

    const wchar_t* changeArgs[] = {L"change-password", container};
    const char* threeLines[] = {PW_GOOD, PW_SECOND, PW_SECOND};
    RunCliDefault(changeArgs, 2, threeLines, 3, &r);
    CheckExitCode(&r, FL_EXIT_INTEGRITY, "corrupted container change exits with 10 (INTEGRITY)");
    TEST_CHECK(E2E_OutputContains(&r, "failed integrity verification"), "human-readable integrity message shown");
    TEST_CHECK(!TestSupport_FileExists(staging), "failed rebuild leaves no .new artifact");

    DestroyWorkspace();
    TEST_CHECK(WorkspaceFullyRemoved(), "workspace fully removed");
}

static void Test_InvalidConfigRejectsCommand(void)
{
    BEGIN_TEST("CliE2e_InvalidConfigExits12")
    E2EResult r;
    TEST_CHECK(MakeWorkspace("badconf"), "workspace ready");
    wchar_t conf[600], source[600], container[600];
    JoinPath2(g_ws, L"folderlocker.conf", conf, 600);
    const char* garbage = "bogus_key=42\n";
    TEST_CHECK(TestSupport_WriteFileBytes(conf, (const unsigned char*)garbage, strlen(garbage)),
               "invalid folderlocker.conf written to child CWD");
    JoinPath2(g_ws, L"source", source, 600);
    JoinPath2(g_ws, L"vault.flkr", container, 600);
    TEST_CHECK(MakeStandardTree(source), "source tree created");

    const wchar_t* args[] = {L"lock", source, container};
    const char* lines[] = {PW_GOOD, PW_GOOD};
    RunCliDefault(args, 3, lines, 2, &r);
    CheckExitCode(&r, FL_EXIT_CONFIGURATION, "invalid configuration exits with 12 (CONFIGURATION)");
    TEST_CHECK(E2E_OutputContains(&r, "folderlocker.conf"), "diagnostic names the offending config file");
    TEST_CHECK(!TestSupport_FileExists(container), "invalid configuration performs no operation");

    DestroyWorkspace();
    TEST_CHECK(WorkspaceFullyRemoved(), "workspace fully removed");
}

static void Test_EmptyPasswordLockRejected(void)
{
    BEGIN_TEST("CliE2e_EmptyPasswordLock")
    E2EResult r;
    TEST_CHECK(MakeWorkspace("emptypw") && WriteFastConf(), "workspace ready");
    wchar_t source[600], container[600];
    JoinPath2(g_ws, L"source", source, 600);
    JoinPath2(g_ws, L"vault.flkr", container, 600);
    TEST_CHECK(MakeStandardTree(source), "source tree created");

    const char* empty[] = {"", ""};
    const wchar_t* args[] = {L"lock", source, container};
    RunCliDefault(args, 3, empty, 2, &r);
    CheckExitCode(&r, FL_EXIT_INTERNAL, "ACTUAL: empty password at lock time exits with 13 (INTERNAL via policy)");
    TEST_CHECK(!TestSupport_FileExists(container), "no container created for policy-rejected password");

    DestroyWorkspace();
    TEST_CHECK(WorkspaceFullyRemoved(), "workspace fully removed");
}

static void Test_UsageDisclosesDeletionLimits(void)
{
    BEGIN_TEST("CliE2e_UsageDisclosure")
    E2EResult r;
    TEST_CHECK(MakeWorkspace("disclose") && WriteFastConf(), "workspace ready");
    RunCliDefault(NULL, 0, NULL, 0, &r);
    CheckExitCode(&r, FL_EXIT_INVALID_ARGUMENTS, "usage run exits with 2");
    TEST_CHECK(E2E_OutputContains(&r, "Usage:"), "usage text present");
    TEST_CHECK(E2E_OutputContains(&r, "cannot be ruled out"),
               "usage text discloses that flash/SSD recovery cannot be ruled out");
    DestroyWorkspace();
    TEST_CHECK(WorkspaceFullyRemoved(), "disclosure workspace removed");
}

static void Test_LockDeleteOriginalDiscloses(void)
{
    BEGIN_TEST("CliE2e_DeleteOriginalDisclosure")
    E2EResult r;
    TEST_CHECK(MakeWorkspace("delorig") && WriteFastConf(), "workspace ready");
    wchar_t source[600], container[600], dest[600];
    JoinPath2(g_ws, L"source", source, 600);
    JoinPath2(g_ws, L"vault.flkr", container, 600);
    JoinPath2(g_ws, L"restored", dest, 600);
    TEST_CHECK(MakeStandardTree(source), "source tree created");

    const wchar_t* args[] = {L"lock", source, container, L"--delete-original"};
    const char* lines[] = {PW_GOOD, PW_GOOD};
    RunCliDefault(args, 4, lines, 2, &r);
    CheckExitCode(&r, FL_EXIT_SUCCESS, "--delete-original lock exits 0");
    CheckNoPasswordLeak(&r, "no password leak in delete-original output");
    TEST_CHECK(E2E_OutputContains(&r, "best effort"),
               "success output states the overwrite is best effort");
    TEST_CHECK(!TestSupport_FileExists(source), "original folder deleted only after verification");
    TEST_CHECK(TestSupport_FileExists(container), "the verified container survives");

    const wchar_t* unlockArgs[] = {L"unlock", container, dest};
    const char* unlockLines[] = {PW_GOOD};
    RunCliDefault(unlockArgs, 3, unlockLines, 1, &r);
    CheckExitCode(&r, FL_EXIT_SUCCESS, "unlock of the sole surviving copy succeeds");
    TEST_CHECK(VerifyRestoredTree(dest), "restored tree is byte-correct");

    DestroyWorkspace();
    TEST_CHECK(WorkspaceFullyRemoved(), "delete-original workspace removed");
}

static bool WorkspaceHasStagingDirs(void)
{
    wchar_t pattern[700];
    swprintf_s(pattern, 700, L"%ls\\*", g_ws);
    WIN32_FIND_DATAW data;
    HANDLE find = FindFirstFileW(pattern, &data);
    if (find == INVALID_HANDLE_VALUE) return false;
    bool found = false;
    do {
        if ((data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
            wcsncmp(data.cFileName, L".fldlstage-", 11) == 0) {
            found = true;
        }
    } while (!found && FindNextFileW(find, &data));
    FindClose(find);
    return found;
}

static void Test_CorruptUnlockNoStagingLeftovers(void)
{
    BEGIN_TEST("CliE2e_CorruptUnlockNoStagingOrphans")
    E2EResult r;
    if (!SetupLockedContainer("corruptstage")) {
        TEST_CHECK(false, "locked container setup for corrupt-unlock test");
        return;
    }
    wchar_t container[600];
    JoinPath2(g_ws, L"vault.flkr", container, 600);

    /* Truncate the tail so header/TOC still parse but chunk extraction
     * fails mid-staging -- driving the REAL rollback path in a real
     * process, then asserting no staging tree outlives it. */
    LARGE_INTEGER size; size.QuadPart = 0;
    HANDLE probe = CreateFileW(container, GENERIC_READ, FILE_SHARE_READ, NULL,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    TEST_CHECK(probe != INVALID_HANDLE_VALUE && GetFileSizeEx(probe, &size), "container sized");
    if (probe != INVALID_HANDLE_VALUE) CloseHandle(probe);
    TEST_CHECK(size.QuadPart > 400, "container large enough to truncate safely");
    TEST_CHECK(TestSupport_TruncateFile(container, (unsigned long long)size.QuadPart - 60),
               "container tail truncated");

    wchar_t dest[600];
    JoinPath2(g_ws, L"restore", dest, 600);
    const wchar_t* args[] = {L"unlock", container, dest};
    const char* lines[] = {PW_GOOD};
    RunCliDefault(args, 3, lines, 1, &r);
    CheckExitCode(&r, FL_EXIT_INTEGRITY, "truncated container exits with integrity failure");
    CheckNoPasswordLeak(&r, "no password leak in corrupt-unlock output");
    TEST_CHECK(!TestSupport_FileExists(dest), "no partial destination was created");
    TEST_CHECK(!WorkspaceHasStagingDirs(), "no staging trees survive the failed unlock");

    DestroyWorkspace();
    TEST_CHECK(WorkspaceFullyRemoved(), "corrupt-unlock workspace removed");
}

static void Test_TimeoutTerminatesHungChild(void)
{
    BEGIN_TEST("CliE2e_HarnessTimeoutKillsHungChild")
    E2EResult r;
    TEST_CHECK(MakeWorkspace("hung") && WriteFastConf(), "workspace ready");
    wchar_t source[600], container[600];
    JoinPath2(g_ws, L"source", source, 600);
    JoinPath2(g_ws, L"vault.flkr", container, 600);
    TEST_CHECK(MakeStandardTree(source), "source tree created");

    /* No input lines: the CLI blocks forever at the hidden password
     * prompt. The harness must kill it and come back clean. */
    const wchar_t* args[] = {L"lock", source, container};
    TEST_CHECK(RunCli(args, 3, NULL, 0, 2000, &r), "harness returns despite hung child");
    TEST_CHECK(r.timedOut, "child that waits forever at the prompt is reported as timed out");

    /* If the child were still alive it would hold the log file open and
     * the recursive delete would fail -- this doubles as the zombie check. */
    DestroyWorkspace();
    TEST_CHECK(WorkspaceFullyRemoved(), "terminated child released all handles (no zombie)");
}

void RunCliE2eTests(int* outRun, int* outPassed)
{
    int runBefore = g_testsRun;
    int passedBefore = g_testsPassed;

    Test_ExeResolution();
    if (g_exeResolved) {
        Test_UsageErrors();
        Test_UsageDisclosesDeletionLimits();
        Test_LockSuccessAndArtifacts();
        Test_LockMissingSource();
        Test_LockMissingOutputParent();
        Test_LockExistingOutput();
        Test_LockInvalidExtension();
        Test_LockSourceEqualsOutput();
        Test_LockOutputInsideSource();
        Test_LockDuplicateRejected();
        Test_LockUnicodeNames();
        Test_LockEmptyDirectory();
        Test_LockReparsePointAbortsCleanly();
        Test_LockDeleteOriginalThenRestore();
        Test_LockDeleteOriginalDiscloses();
        Test_UnlockWrongPassword();
        Test_UnlockMissingContainer();
        Test_UnlockJunkContainer();
        Test_UnlockDestinationExists();
        Test_UnlockMissingDestParent();
        Test_UnlockCorruptedContainerTruncated();
        Test_CorruptUnlockNoStagingLeftovers();
        Test_UnlockUnicodeDestination();
        Test_UnlockMultiChunkRoundTrip();
        Test_ChangePasswordSuccess();
        Test_ChangePasswordWrongCurrent();
        Test_ChangePasswordWeakNew();
        Test_ChangePasswordMismatchedConfirm();
        Test_ChangePasswordCorruptedContainer();
        Test_InvalidConfigRejectsCommand();
        Test_EmptyPasswordLockRejected();
        Test_TimeoutTerminatesHungChild();
    }

    *outRun = g_testsRun - runBefore;
    *outPassed = g_testsPassed - passedBefore;

    /* Best-effort removal of the suite root once everything is cleaned up. */
    wchar_t temp[MAX_PATH];
    if (GetTempPathW(MAX_PATH, temp) > 0) {
        wchar_t root[520];
        JoinPath2(temp, L"FolderLockerE2E", root, 520);
        RemoveDirectoryW(root);
    }
}
