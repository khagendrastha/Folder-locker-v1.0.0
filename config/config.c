#include "config.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include "../crypto/crypto_types.h"

#define CONFIG_MIN_CHUNK_SIZE 4096u
#define CONFIG_MAX_CHUNK_SIZE (64u * 1024u * 1024u)

void Config_SetDefaults(FolderLockerConfig* config)
{
    if (!config) return;
    config->pbkdf2Iterations = FL_PBKDF2_DEFAULT_ITERATIONS;
    config->chunkSize = 4u * 1024u * 1024u;
    config->minLogLevel = LOG_LEVEL_INFO;
    config->formatVersion = 1u;
}

static bool IsPowerOfTwo(unsigned int value) { return value != 0 && (value & (value - 1)) == 0; }

ConfigStatus Config_Validate(const FolderLockerConfig* config)
{
    if (!config) return CONFIG_ERR_INVALID_ARG;
    if (config->pbkdf2Iterations < FL_PBKDF2_MIN_ITERATIONS || config->pbkdf2Iterations > FL_PBKDF2_MAX_ITERATIONS) return CONFIG_ERR_RANGE;
    if (config->chunkSize < CONFIG_MIN_CHUNK_SIZE || config->chunkSize > CONFIG_MAX_CHUNK_SIZE || !IsPowerOfTwo(config->chunkSize)) return CONFIG_ERR_RANGE;
    if (config->minLogLevel < LOG_LEVEL_DEBUG || config->minLogLevel > LOG_LEVEL_ERROR || config->formatVersion != 1u) return CONFIG_ERR_RANGE;
    return CONFIG_OK;
}

static bool ParseUnsigned(const wchar_t* value, unsigned int* out)
{
    wchar_t* end = NULL; unsigned long parsed = wcstoul(value, &end, 10);
    if (end == value || parsed > UINT32_MAX) return false;
    while (*end == L' ' || *end == L'\t' || *end == L'\r' || *end == L'\n') end++;
    if (*end != L'\0') return false;
    *out = (unsigned int)parsed; return true;
}

static bool ParseLogLevel(const wchar_t* value, LogLevel* out)
{
    if (_wcsicmp(value, L"DEBUG") == 0) *out = LOG_LEVEL_DEBUG;
    else if (_wcsicmp(value, L"INFO") == 0) *out = LOG_LEVEL_INFO;
    else if (_wcsicmp(value, L"WARN") == 0) *out = LOG_LEVEL_WARN;
    else if (_wcsicmp(value, L"ERROR") == 0) *out = LOG_LEVEL_ERROR;
    else return false;
    return true;
}

ConfigStatus Config_Load(const wchar_t* path, FolderLockerConfig* config)
{
    if (!path || !config) return CONFIG_ERR_INVALID_ARG;
    FILE* file = NULL;
    errno_t error = _wfopen_s(&file, path, L"r");
    if (error != 0 || !file) return error == ENOENT ? CONFIG_ERR_NOT_FOUND : CONFIG_ERR_IO;
    FolderLockerConfig parsed; Config_SetDefaults(&parsed);
    wchar_t line[256];
    while (fgetws(line, 256, file)) {
        wchar_t key[64], value[128];
        if (line[0] == L'\n' || line[0] == L'\r' || line[0] == L'#' || line[0] == L';') continue;
        if (swscanf_s(line, L" %63[^=]= %127s", key, (unsigned)_countof(key), value, (unsigned)_countof(value)) != 2) { fclose(file); return CONFIG_ERR_FORMAT; }
        if (_wcsicmp(key, L"pbkdf2_iterations") == 0) { if (!ParseUnsigned(value, &parsed.pbkdf2Iterations)) { fclose(file); return CONFIG_ERR_FORMAT; } }
        else if (_wcsicmp(key, L"chunk_size") == 0) { if (!ParseUnsigned(value, &parsed.chunkSize)) { fclose(file); return CONFIG_ERR_FORMAT; } }
        else if (_wcsicmp(key, L"log_level") == 0) { if (!ParseLogLevel(value, &parsed.minLogLevel)) { fclose(file); return CONFIG_ERR_FORMAT; } }
        else if (_wcsicmp(key, L"format_version") == 0) { if (!ParseUnsigned(value, &parsed.formatVersion)) { fclose(file); return CONFIG_ERR_FORMAT; } }
        else { fclose(file); return CONFIG_ERR_FORMAT; }
    }
    if (ferror(file)) { fclose(file); return CONFIG_ERR_IO; }
    fclose(file);
    ConfigStatus status = Config_Validate(&parsed);
    if (status == CONFIG_OK) *config = parsed;
    return status;
}

ConfigStatus Config_Save(const wchar_t* path, const FolderLockerConfig* config)
{
    if (!path || !config) return CONFIG_ERR_INVALID_ARG;
    ConfigStatus status = Config_Validate(config); if (status != CONFIG_OK) return status;
    FILE* file = NULL;
    if (_wfopen_s(&file, path, L"w") != 0 || !file) return CONFIG_ERR_IO;
    int result = fwprintf(file, L"# FolderLocker configuration\n# Values are validated before use.\n\n"
                           L"pbkdf2_iterations=%u\nchunk_size=%u\nlog_level=%ls\nformat_version=%u\n",
                           config->pbkdf2Iterations, config->chunkSize,
                           config->minLogLevel == LOG_LEVEL_DEBUG ? L"DEBUG" : config->minLogLevel == LOG_LEVEL_WARN ? L"WARN" : config->minLogLevel == LOG_LEVEL_ERROR ? L"ERROR" : L"INFO",
                           config->formatVersion);
    if (result < 0 || fflush(file) != 0) status = CONFIG_ERR_IO;
    fclose(file); return status;
}
