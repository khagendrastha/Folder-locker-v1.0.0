#ifndef FOLDERLOCKER_CONFIG_H
#define FOLDERLOCKER_CONFIG_H

#include <stdint.h>
#include <wchar.h>
#include <stdbool.h>
#include "../logging/logger.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum ConfigStatus {
    CONFIG_OK = 0,
    CONFIG_ERR_INVALID_ARG,
    CONFIG_ERR_NOT_FOUND,
    CONFIG_ERR_IO,
    CONFIG_ERR_FORMAT,
    CONFIG_ERR_RANGE
} ConfigStatus;

typedef struct FolderLockerConfig {
    unsigned int pbkdf2Iterations;
    unsigned int chunkSize;
    LogLevel minLogLevel;
    unsigned int formatVersion;
} FolderLockerConfig;

void Config_SetDefaults(FolderLockerConfig* config);
ConfigStatus Config_Validate(const FolderLockerConfig* config);
ConfigStatus Config_Load(const wchar_t* path, FolderLockerConfig* config);
ConfigStatus Config_Save(const wchar_t* path, const FolderLockerConfig* config);

#ifdef __cplusplus
}
#endif

#endif
