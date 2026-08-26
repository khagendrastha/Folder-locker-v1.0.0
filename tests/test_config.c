#include <windows.h>
#include <stdio.h>
#include <string.h>
#include "../config/config.h"
#include "test_support.h"
#include "test_runner.h"

static int g_testsRun = 0;
static int g_testsPassed = 0;

static bool WriteTextFile(const wchar_t* path, const wchar_t* text)
{
    FILE* file = NULL;
    if (_wfopen_s(&file, path, L"w") != 0 || !file) return false;
    bool ok = fwprintf(file, L"%ls", text) >= 0 && fflush(file) == 0;
    fclose(file);
    return ok;
}

void RunConfigTests(int* outRun, int* outPassed)
{
    printf("--- Configuration module tests ---\n");
    g_testsRun = 0; g_testsPassed = 0;
    FolderLockerConfig defaults;
    Config_SetDefaults(&defaults);
    TEST_CHECK(Config_Validate(&defaults) == CONFIG_OK, "default configuration is valid");
    FolderLockerConfig invalid = defaults; invalid.chunkSize = 12345;
    TEST_CHECK(Config_Validate(&invalid) == CONFIG_ERR_RANGE, "non-power-of-two chunk size is rejected");
    invalid = defaults; invalid.pbkdf2Iterations = 1;
    TEST_CHECK(Config_Validate(&invalid) == CONFIG_ERR_RANGE, "unsafe iteration count is rejected");
    invalid = defaults; invalid.minLogLevel = (LogLevel)99;
    TEST_CHECK(Config_Validate(&invalid) == CONFIG_ERR_RANGE, "invalid log level is rejected");
    invalid = defaults; invalid.formatVersion = 2;
    TEST_CHECK(Config_Validate(&invalid) == CONFIG_ERR_RANGE, "unsupported format version is rejected");
    wchar_t path[MAX_PATH];
    DWORD length = GetTempPathW(MAX_PATH, path);
    if (length > 0 && length < MAX_PATH) {
        wcscat_s(path, MAX_PATH, L"FolderLockerConfigTest.conf");
        FolderLockerConfig saved = defaults; saved.chunkSize = 65536; saved.minLogLevel = LOG_LEVEL_DEBUG;
        TEST_CHECK(Config_Save(path, &saved) == CONFIG_OK, "configuration saves successfully");
        FolderLockerConfig loaded; Config_SetDefaults(&loaded);
        TEST_CHECK(Config_Load(path, &loaded) == CONFIG_OK && loaded.chunkSize == saved.chunkSize && loaded.minLogLevel == saved.minLogLevel, "saved configuration loads with the same values");
        TEST_CHECK(Config_Load(L"C:\\FolderLocker_Config_File_That_Does_Not_Exist.conf", &loaded) == CONFIG_ERR_NOT_FOUND, "missing external configuration is reported without failure");
        TEST_CHECK(WriteTextFile(path, L"chunk_size=not-a-number\n") && Config_Load(path, &loaded) == CONFIG_ERR_FORMAT, "malformed numeric configuration is rejected");
        TEST_CHECK(WriteTextFile(path, L"log_level=TRACE\n") && Config_Load(path, &loaded) == CONFIG_ERR_FORMAT, "invalid log level configuration is rejected");
        TEST_CHECK(WriteTextFile(path, L"format_version=2\n") && Config_Load(path, &loaded) == CONFIG_ERR_RANGE, "unsupported configuration version is rejected");
        TEST_CHECK(WriteTextFile(path, L"pbkdf2_iterations=600000\nchunk_size=12345\nlog_level=INFO\nformat_version=1\n") && Config_Load(path, &loaded) == CONFIG_ERR_RANGE, "invalid chunk size configuration is rejected");
        TEST_CHECK(WriteTextFile(path, L"pbkdf2_iterations=999\nchunk_size=4194304\nlog_level=INFO\nformat_version=1\n") && Config_Load(path, &loaded) == CONFIG_ERR_RANGE, "out-of-range iteration configuration is rejected");
        DeleteFileW(path);
    } else {
        TEST_CHECK(false, "configuration saves successfully");
        TEST_CHECK(false, "saved configuration loads with the same values");
    }
    *outRun = g_testsRun; *outPassed = g_testsPassed;
}
