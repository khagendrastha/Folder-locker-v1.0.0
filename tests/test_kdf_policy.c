/*
 * test_kdf_policy.c
 *
 * Module 15: PBKDF2 iteration-policy tests. Verifies:
 *   - Header iteration bounds (DoS fix)
 *   - Config iteration validation
 *   - New containers use configured iterations
 *   - Existing containers unlock regardless of config changes
 *   - Change-password adopts current config iterations
 *   - Bench mode smoke test (via trusted CLI subcommand)
 *
 * These tests are fast (all <100ms runtime) except the bench smoke
 * test which runs the actual binary in --quick mode (~2-5s).
 */

#include "test_e2e_proc.h"
#include "test_fs_helpers.h"
#include "test_support.h"

static int g_testsRun = 0;
static int g_testsPassed = 0;

#include "../container/container_format.h"
#include "../container/container_types.h"
#include "../config/config.h"
#include "../crypto/crypto_types.h"
#include "../src/app_service.h"
#include "../src/exit_codes.h"
#include "../password/password_types.h"

/* Minimal valid header for bounds testing. */
static ContainerHeader MakeValidBase(void)
{
    ContainerHeader h;
    memset(&h, 0, sizeof(h));
    memcpy(h.magic, FL_CONTAINER_MAGIC, 4);
    h.version = FL_CONTAINER_VERSION;
    h.iterations = FL_PBKDF2_MIN_ITERATIONS;
    h.chunkSize = 4096;
    h.tocOffset = FL_CONTAINER_HEADER_SIZE;
    h.payloadOffset = FL_CONTAINER_HEADER_SIZE + 64;
    return h;
}

/* ---- Header iteration bounds ---- */

static void TestHeaderBounds(void)
{
    printf("TestHeaderBounds:\n");

    ContainerHeader h = MakeValidBase();

    /* Zero iterations -- must reject. */
    h.iterations = 0;
    TEST_CHECK(ContainerFormat_ValidateHeader(&h) != CONTAINER_OK,
               "header iterations=0 is rejected");

    /* Below minimum -- must reject. */
    h.iterations = FL_PBKDF2_MIN_ITERATIONS - 1;
    TEST_CHECK(ContainerFormat_ValidateHeader(&h) != CONTAINER_OK,
               "header iterations=MIN-1 is rejected");

    /* At minimum -- must accept. */
    h.iterations = FL_PBKDF2_MIN_ITERATIONS;
    TEST_CHECK(ContainerFormat_ValidateHeader(&h) == CONTAINER_OK,
               "header iterations=MIN is accepted");

    /* At maximum -- must accept. */
    h.iterations = FL_PBKDF2_MAX_ITERATIONS;
    TEST_CHECK(ContainerFormat_ValidateHeader(&h) == CONTAINER_OK,
               "header iterations=MAX is accepted");

    /* Above maximum -- must reject. */
    h.iterations = FL_PBKDF2_MAX_ITERATIONS + 1;
    TEST_CHECK(ContainerFormat_ValidateHeader(&h) != CONTAINER_OK,
               "header iterations=MAX+1 is rejected");

    /* UINT32_MAX -- must reject. */
    h.iterations = 0xFFFFFFFF;
    TEST_CHECK(ContainerFormat_ValidateHeader(&h) != CONTAINER_OK,
               "header iterations=0xFFFFFFFF is rejected");
}

/* ---- Config validation ---- */

static void TestConfigBounds(void)
{
    printf("TestConfigBounds:\n");

    FolderLockerConfig config;
    Config_SetDefaults(&config);

    /* Valid config passes. */
    config.pbkdf2Iterations = FL_PBKDF2_MIN_ITERATIONS;
    TEST_CHECK(Config_Validate(&config) == CONFIG_OK,
               "config iterations=MIN is accepted");

    config.pbkdf2Iterations = FL_PBKDF2_MAX_ITERATIONS;
    TEST_CHECK(Config_Validate(&config) == CONFIG_OK,
               "config iterations=MAX is accepted");

    /* Below minimum -- must reject. */
    config.pbkdf2Iterations = FL_PBKDF2_MIN_ITERATIONS - 1;
    TEST_CHECK(Config_Validate(&config) == CONFIG_ERR_RANGE,
               "config iterations=MIN-1 is rejected");

    /* Above maximum -- must reject. */
    config.pbkdf2Iterations = FL_PBKDF2_MAX_ITERATIONS + 1;
    TEST_CHECK(Config_Validate(&config) == CONFIG_ERR_RANGE,
               "config iterations=MAX+1 is rejected");

    /* Default uses FL_PBKDF2_DEFAULT_ITERATIONS. */
    Config_SetDefaults(&config);
    TEST_CHECK(config.pbkdf2Iterations == FL_PBKDF2_DEFAULT_ITERATIONS,
               "Config_SetDefaults uses FL_PBKDF2_DEFAULT_ITERATIONS");
}

/* ---- Service-level iteration adoption ---- */

static wchar_t g_ws[520];
static unsigned long g_wsCounter = 0;
static wchar_t g_exe[MAX_PATH];
static bool g_exeResolved = false;

static void JoinPath2(const wchar_t* root, const wchar_t* leaf, wchar_t* out, size_t outChars)
{
    swprintf_s(out, outChars, L"%ls\\%ls", root, leaf);
}

static bool MakeWorkspace(const char* tag)
{
    wchar_t temp[MAX_PATH];
    if (GetTempPathW(MAX_PATH, temp) == 0) return false;
    wchar_t name[128];
    swprintf_s(name, 128, L"FolderLockerKdfPolicy\\kdf_%llu_%lu_%hs",
               (unsigned long long)GetTickCount64(), ++g_wsCounter, tag);
    JoinPath2(temp, name, g_ws, 520);
    wchar_t parent[520];
    wcscpy_s(parent, 520, g_ws);
    wchar_t* slash = wcsrchr(parent, L'\\');
    if (!slash) return false;
    *slash = L'\0';
    CreateDirectoryW(parent, NULL);
    return CreateDirectoryW(g_ws, NULL) != 0;
}

static void WriteTextFile(const wchar_t* path, const char* text)
{
    TestSupport_WriteFileBytes(path, (const unsigned char*)text, strlen(text));
}

static bool WriteConf(const wchar_t* ws, unsigned int iterations)
{
    wchar_t path[600];
    JoinPath2(ws, L"folderlocker.conf", path, 600);
    char contents[256];
    sprintf_s(contents, 256, "pbkdf2_iterations=%u\nlog_level=ERROR\n", iterations);
    return TestSupport_WriteFileBytes(path, (const unsigned char*)contents, strlen(contents));
}

static bool MakeSourceFolder(const wchar_t* ws, const wchar_t* sourceName, wchar_t* outSource, size_t outLen)
{
    JoinPath2(ws, sourceName, outSource, outLen);
    if (!CreateDirectoryW(outSource, NULL)) return false;
    wchar_t file[700];
    JoinPath2(outSource, L"test.txt", file, 700);
    WriteTextFile(file, "kdf-policy-test-content");
    return true;
}

static bool ResolveExe(void)
{
    if (g_exeResolved) return true;
#ifdef _DEBUG
    const wchar_t* configuration = L"Debug";
#else
    const wchar_t* configuration = L"Release";
#endif
    wchar_t testsExe[MAX_PATH];
    if (GetModuleFileNameW(NULL, testsExe, MAX_PATH) == 0) return false;
    wchar_t candidate[MAX_PATH];
    wcscpy_s(candidate, MAX_PATH, testsExe);
    wchar_t* slash = wcsrchr(candidate, L'\\');
    if (!slash) return false;
    *slash = L'\0';
    swprintf_s(g_exe, MAX_PATH, L"%ls\\FolderLocker.exe", candidate);
    if (GetFileAttributesW(g_exe) != INVALID_FILE_ATTRIBUTES) { g_exeResolved = true; return true; }
    for (int depth = 0; depth < 8; depth++) {
        slash = wcsrchr(candidate, L'\\');
        if (!slash) break;
        *slash = L'\0';
        swprintf_s(g_exe, MAX_PATH, L"%ls\\build\\%ls\\x64\\FolderLocker.exe", candidate, configuration);
        if (GetFileAttributesW(g_exe) != INVALID_FILE_ATTRIBUTES) { g_exeResolved = true; return true; }
    }
    return false;
}

static FolderLockerConfig FastConfig(unsigned int iterations, unsigned int chunkSize)
{
    FolderLockerConfig config;
    memset(&config, 0, sizeof(config));
    config.pbkdf2Iterations = iterations;
    config.chunkSize = chunkSize;
    config.minLogLevel = LOG_LEVEL_ERROR;
    config.formatVersion = 1;
    return config;
}

static bool OutputLeaksPasswords(const E2EResult* r)
{
    return r->outputLength > 0 && strstr(r->output, "folderlocker-public-bench-fixture") != NULL;
}

static void TestNewContainerAdoptsIterations(void)
{
    printf("TestNewContainerAdoptsIterations:\n");

    wchar_t source[600], dest[600], restore[600];
    if (!MakeWorkspace("adopt")) return;
    if (!MakeSourceFolder(g_ws, L"src", source, 600)) return;
    JoinPath2(g_ws, L"test.flkr", dest, 600);
    JoinPath2(g_ws, L"out", restore, 600);

    unsigned int targetIterations = 15000u;
    WriteConf(g_ws, targetIterations);

    FolderLockerConfig config = FastConfig(targetIterations, 4096u);
    FolderLockerServiceOptions options = {&config, NULL, NULL, NULL, NULL};
    char lockPw[] = "kdf-test-password-A";

    int lockResult = FolderLockerService_Lock(source, dest, false, lockPw, strlen(lockPw), &options);
    TEST_CHECK(lockResult == 0, "lock with iterations=15000 succeeded");

    if (lockResult == 0) {
        /* Read back the header to verify iterations. */
        FILE* f = NULL;
        _wfopen_s(&f, dest, L"rb");
        TEST_CHECK(f != NULL, "container file opened for header read");
        if (f) {
            ContainerHeader h;
            ContainerStatus cs = ContainerFormat_ReadHeader(f, &h);
            fclose(f);
            TEST_CHECK(cs == CONTAINER_OK, "header read OK");
            TEST_CHECK(h.iterations == targetIterations,
                       "new container stored configured iterations");
        }

        /* Unlock succeeds.  (Lock zeroes its password buffer, so we
         * need a fresh copy.) */
        char unlockPw[] = "kdf-test-password-A";
        int unlockResult = FolderLockerService_Unlock(dest, restore, unlockPw, strlen(unlockPw), &options);
        TEST_CHECK(unlockResult == 0, "unlock succeeded with stored iterations");
    }
}

static void TestUnlockIgnoresConfigChange(void)
{
    printf("TestUnlockIgnoresConfigChange:\n");

    wchar_t source[600], dest[600], restore[600];
    if (!MakeWorkspace("ignore")) return;
    if (!MakeSourceFolder(g_ws, L"src", source, 600)) return;
    JoinPath2(g_ws, L"test.flkr", dest, 600);
    JoinPath2(g_ws, L"out", restore, 600);

    unsigned int lockIterations = 15000u;
    WriteConf(g_ws, lockIterations);

    FolderLockerConfig lockConfig = FastConfig(lockIterations, 4096u);
    FolderLockerServiceOptions lockOpts = {&lockConfig, NULL, NULL, NULL, NULL};
    char lockPw[] = "kdf-test-password-B";

    int lockResult = FolderLockerService_Lock(source, dest, false, lockPw, strlen(lockPw), &lockOpts);
    TEST_CHECK(lockResult == 0, "lock succeeded");

    if (lockResult == 0) {
        /* Now change the config to a DIFFERENT iteration count. */
        unsigned int newIterations = 20000u;
        WriteConf(g_ws, newIterations);
        FolderLockerConfig unlockConfig = FastConfig(newIterations, 8192u);
        FolderLockerServiceOptions unlockOpts = {&unlockConfig, NULL, NULL, NULL, NULL};

        char unlockPw[] = "kdf-test-password-B";
        int unlockResult = FolderLockerService_Unlock(dest, restore, unlockPw, strlen(unlockPw), &unlockOpts);
        TEST_CHECK(unlockResult == 0,
                   "unlock succeeds despite config having different iterations");
    }
}

static void TestChangePasswordAdoptsIterations(void)
{
    printf("TestChangePasswordAdoptsIterations:\n");

    wchar_t source[600], dest[600], restore[600];
    if (!MakeWorkspace("rotate")) return;
    if (!MakeSourceFolder(g_ws, L"src", source, 600)) return;
    JoinPath2(g_ws, L"test.flkr", dest, 600);
    JoinPath2(g_ws, L"out", restore, 600);

    unsigned int createIterations = 12000u;
    WriteConf(g_ws, createIterations);

    FolderLockerConfig createConfig = FastConfig(createIterations, 8192u);
    FolderLockerServiceOptions createOpts = {&createConfig, NULL, NULL, NULL, NULL};
    char lockPw[] = "kdf-test-old-password";
    char newPw[] = "kdf-test-new-password-C";

    int lockResult = FolderLockerService_Lock(source, dest, false, lockPw, strlen(lockPw), &createOpts);
    TEST_CHECK(lockResult == 0, "lock succeeded with initial iterations");
    if (lockResult != 0) return;

    /* Change config to new iteration count. */
    unsigned int rotateIterations = 18000u;
    WriteConf(g_ws, rotateIterations);
    FolderLockerConfig rotateConfig = FastConfig(rotateIterations, 8192u);
    FolderLockerServiceOptions rotateOpts = {&rotateConfig, NULL, NULL, NULL, NULL};

    /* Lock zeroes the password buffer, so re-copy for change-password. */
    char cpOldPw[] = "kdf-test-old-password";
    int cpResult = FolderLockerService_ChangePassword(dest, cpOldPw, strlen(cpOldPw),
                                                      newPw, strlen(newPw), &rotateOpts);
    TEST_CHECK(cpResult == 0, "change-password succeeded");
    if (cpResult != 0) return;

    /* Read header: iterations should be the NEW config value. */
    FILE* f = NULL;
    _wfopen_s(&f, dest, L"rb");
    TEST_CHECK(f != NULL, "container file opened for header read after rotate");
    if (f) {
        ContainerHeader h;
        ContainerStatus cs = ContainerFormat_ReadHeader(f, &h);
        fclose(f);
        TEST_CHECK(cs == CONTAINER_OK, "header read OK after rotate");
        TEST_CHECK(h.iterations == rotateIterations,
                   "change-password adopted new config iterations");
        TEST_CHECK(h.chunkSize == 8192u,
                   "change-password preserved chunk size");
    }

    /* Unlock with new password.  (ChangePassword zeroes both password
     * buffers on all paths, so we need a fresh copy.) */
    char unlockPw[] = "kdf-test-new-password-C";
    int unlockResult = FolderLockerService_Unlock(dest, restore, unlockPw, strlen(unlockPw), &rotateOpts);
    TEST_CHECK(unlockResult == 0, "unlock with new password succeeded");
}

static void TestBenchSmoke(void)
{
    printf("TestBenchSmoke:\n");

    if (!ResolveExe()) {
        printf("  [SKIP] FolderLocker.exe not found\n");
        g_testsRun += 5;
        return;
    }

    /* kdf-bench --quick should complete fast and exit 0. */
    const wchar_t* args[] = { L"kdf-bench", L"--quick" };
    E2EResult result;
    E2E_EnsureOwnConsoleFreed();
    bool launched = E2E_Run(g_exe, g_ws, args, 2, NULL, 0, 30000, &result);

    TEST_CHECK(launched, "kdf-bench --quick launched");
    if (!launched) { g_testsRun += 4; return; }

    TEST_CHECK(result.exitCode == 0, "kdf-bench --quick exited 0");
    TEST_CHECK(E2E_OutputContains(&result, "Recommended default:"),
               "kdf-bench output contains 'Recommended default:'");
    TEST_CHECK(E2E_OutputContains(&result, "PBKDF2-HMAC-SHA256"),
               "kdf-bench output contains 'PBKDF2-HMAC-SHA256'");
    TEST_CHECK(!OutputLeaksPasswords(&result),
               "kdf-bench output does not leak the bench fixture password");

    /* Parse the recommended default and verify bounds. */
    const char* marker = strstr(result.output, "Recommended default: ");
    if (marker) {
        int recommended = atoi(marker + 21);
        g_testsRun++;
        if (recommended >= (int)FL_PBKDF2_MIN_ITERATIONS && recommended <= (int)FL_PBKDF2_MAX_ITERATIONS) {
            printf("  [PASS] recommended default %d is within [%u, %u]\n",
                   recommended, FL_PBKDF2_MIN_ITERATIONS, FL_PBKDF2_MAX_ITERATIONS);
            g_testsPassed++;
        } else {
            printf("  [FAIL] recommended default %d is outside bounds (line %d)\n",
                   recommended, __LINE__);
        }
    }
}

void RunKdfPolicyTests(int* outRun, int* outPassed)
{
    int runBefore = g_testsRun;
    int passedBefore = g_testsPassed;

    printf("Module 15: KDF iteration policy\n");

    TestHeaderBounds();
    TestConfigBounds();
    TestNewContainerAdoptsIterations();
    TestUnlockIgnoresConfigChange();
    TestChangePasswordAdoptsIterations();
    TestBenchSmoke();

    *outRun = g_testsRun - runBefore;
    *outPassed = g_testsPassed - passedBefore;
}
