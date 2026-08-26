/*
 * logger.h
 *
 * Minimal, dependency-free logging facility for FolderLocker.
 *
 * SECURITY CONTRACT (read before calling any LOG_* macro elsewhere in the
 * codebase):
 *   - NEVER pass a password, derived key, IV, salt, or any other secret
 *     material to Logger_Log(), even at LOG_LEVEL_DEBUG.
 *   - It is fine to log THAT a key was derived, THAT a password was
 *     verified, THAT a file was encrypted. It is never fine to log the
 *     bytes involved.
 *   - Prefer logging identifiers (file paths, counts, error codes) over
 *     raw data.
 */

#ifndef FOLDERLOCKER_LOGGER_H
#define FOLDERLOCKER_LOGGER_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum LogLevel {
    LOG_LEVEL_DEBUG = 0,
    LOG_LEVEL_INFO  = 1,
    LOG_LEVEL_WARN  = 2,
    LOG_LEVEL_ERROR = 3
} LogLevel;

/*
 * Initializes the logger.
 *
 * logFilePath : path to the log file to append to (created if missing).
 *               Pass NULL to log to console only.
 * minLevel    : messages below this level are discarded.
 *
 * Returns true on success, false if the log file could not be opened.
 * Must be called once, before any LOG_* macro is used, and paired with
 * a later call to Logger_Shutdown().
 */
bool Logger_Init(const char* logFilePath, LogLevel minLevel);

/*
 * Flushes and closes the log file. Safe to call even if Logger_Init
 * failed or was never called.
 */
void Logger_Shutdown(void);

/*
 * Formats and writes a log message (printf-style). Thread safety is not
 * yet implemented -- see DeveloperNotes.md, this is a tracked improvement
 * for when the orchestrator becomes multi-threaded.
 */
void Logger_Log(LogLevel level, const char* format, ...);

#define LOG_DEBUG(...) Logger_Log(LOG_LEVEL_DEBUG, __VA_ARGS__)
#define LOG_INFO(...)  Logger_Log(LOG_LEVEL_INFO,  __VA_ARGS__)
#define LOG_WARN(...)  Logger_Log(LOG_LEVEL_WARN,  __VA_ARGS__)
#define LOG_ERROR(...) Logger_Log(LOG_LEVEL_ERROR, __VA_ARGS__)

#ifdef __cplusplus
}
#endif

#endif /* FOLDERLOCKER_LOGGER_H */
