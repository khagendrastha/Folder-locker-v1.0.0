/*
 * logger.c
 *
 * See logger.h for the security contract this module operates under.
 */

#include "logger.h"

#include <windows.h>
#include <stdio.h>
#include <stdarg.h>

/* Module-level state. Deliberately not exposed outside this file --
 * everything else talks to the logger only through Logger_* functions. */
static FILE*    g_logFile   = NULL;
static LogLevel g_minLevel  = LOG_LEVEL_INFO;
static bool     g_initDone  = false;

static const char* LevelToString(LogLevel level)
{
    switch (level) {
        case LOG_LEVEL_DEBUG: return "DEBUG";
        case LOG_LEVEL_INFO:  return "INFO ";
        case LOG_LEVEL_WARN:  return "WARN ";
        case LOG_LEVEL_ERROR: return "ERROR";
        default:              return "?????";
    }
}

/*
 * We use the Windows API's GetLocalTime() rather than the C standard
 * library's time()/localtime() for one concrete reason: localtime() in
 * the Microsoft CRT is not guaranteed thread-safe unless you use the
 * localtime_s() variant, and even then you're paying for a conversion
 * from time_t that GetLocalTime() gives us directly as a SYSTEMTIME
 * struct, already broken into year/month/day/hour/minute/second/ms.
 * Since this project already commits to the Windows API for filesystem
 * work, using it here too keeps us consistent instead of mixing two
 * different platform abstractions for no benefit.
 */
static void FormatTimestamp(char* buffer, size_t bufferSize)
{
    SYSTEMTIME st;
    GetLocalTime(&st);

    _snprintf_s(buffer, bufferSize, _TRUNCATE,
                "%04d-%02d-%02d %02d:%02d:%02d.%03d",
                st.wYear, st.wMonth, st.wDay,
                st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
}

bool Logger_Init(const char* logFilePath, LogLevel minLevel)
{
    g_minLevel = minLevel;

    if (logFilePath != NULL) {
        /* "a" (append), not "w" (truncate) -- we want a running history
         * across runs, not to blow away yesterday's log every launch. */
        errno_t err = fopen_s(&g_logFile, logFilePath, "a");
        if (err != 0 || g_logFile == NULL) {
            g_logFile = NULL;
            return false;
        }
    }

    g_initDone = true;
    Logger_Log(LOG_LEVEL_INFO, "Logger initialized (minLevel=%s, file=%s)",
               LevelToString(minLevel),
               logFilePath != NULL ? logFilePath : "(console only)");
    return true;
}

void Logger_Shutdown(void)
{
    if (g_initDone) {
        Logger_Log(LOG_LEVEL_INFO, "Logger shutting down");
    }

    if (g_logFile != NULL) {
        fflush(g_logFile);
        fclose(g_logFile);
        g_logFile = NULL;
    }

    g_initDone = false;
}

void Logger_Log(LogLevel level, const char* format, ...)
{
    if (level < g_minLevel) {
        return;
    }

    char timestamp[32];
    FormatTimestamp(timestamp, sizeof(timestamp));

    char message[1024];
    va_list args;
    va_start(args, format);
    _vsnprintf_s(message, sizeof(message), _TRUNCATE, format, args);
    va_end(args);

    /* WARN and ERROR go to stderr so they're visible even if the caller
     * has redirected stdout somewhere (e.g. piping progress output). */
    FILE* console = (level >= LOG_LEVEL_WARN) ? stderr : stdout;
    fprintf(console, "[%s] [%s] %s\n", timestamp, LevelToString(level), message);

    if (g_logFile != NULL) {
        fprintf(g_logFile, "[%s] [%s] %s\n", timestamp, LevelToString(level), message);
        fflush(g_logFile); /* flush every line: a crash shouldn't cost us
                               the log line that would explain the crash. */
    }
}
