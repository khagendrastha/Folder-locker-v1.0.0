/*
 * test_e2e_proc.h
 *
 * Process-launch harness for the CLI end-to-end suite: runs the REAL
 * FolderLocker.exe as a child process and captures its exit code and
 * console output.
 *
 * Why a hidden console + debugger-gated attachment instead of ConPTY?
 * password/prompt.c refuses redirected stdin (GetConsoleMode gate), so
 * the child needs a genuine console. This environment's ConPTY client
 * attachment is unusable (clients die with STATUS_DLL_INIT_FAILED and
 * the host never emits output -- verified empirically), while plain
 * hidden consoles work fine. So we:
 *
 *   1. detach from our own console once (stale CRT fds keep working),
 *   2. spawn FolderLocker.exe with CREATE_NEW_CONSOLE | DEBUG_PROCESS,
 *      hidden window,
 *   3. treat the loader's initial breakpoint as the deterministic
 *      "child is alive and its console exists" barrier,
 *   4. AttachConsole(pid), open CONOUT$/CONIN$, queue prompt lines as
 *      key events into the child's input buffer,
 *   5. resume, wait (with timeout + TerminateProcess), scrape the
 *      screen buffer through our still-open CONOUT$,
 *   6. FreeConsole, drain remaining debug events.
 *
 * Safety contract: a hung child is always TerminateProcess()d (which
 * surfaces as EXIT_PROCESS_DEBUG_EVENT), every debug event is drained,
 * handles are closed exactly once, and our own console is never needed
 * again afterwards -- the harness never leaks a zombie or wedges the
 * test suite.
 *
 * TEST INFRASTRUCTURE ONLY -- nothing here ships in the product.
 */

#ifndef FOLDERLOCKER_TEST_E2E_PROC_H
#define FOLDERLOCKER_TEST_E2E_PROC_H

#include <windows.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define E2E_OUTPUT_CAP (32u * 1024u)
#define E2E_DEFAULT_TIMEOUT_MS 60000ul

typedef struct E2EResult {
    bool launched;
    bool timedOut;
    bool attachedToChildConsole;
    DWORD exitCode;
    char output[E2E_OUTPUT_CAP]; /* rendered console screen text */
    size_t outputLength;
} E2EResult;

static bool g_e2eOwnConsoleFreed = false;

/* The tests process must be console-less so AttachConsole(child) is
 * legal. Existing CRT stdio descriptors stay valid across FreeConsole,
 * so suite logging keeps flowing to wherever it already pointed. */
static void E2E_EnsureOwnConsoleFreed(void)
{
    if (!g_e2eOwnConsoleFreed) {
        FreeConsole();
        g_e2eOwnConsoleFreed = true;
    }
}

/* Queues one line (plus Enter) into the child's console input buffer. */
static void E2E_FeedLine(HANDLE conIn, const char* line)
{
    if (conIn == INVALID_HANDLE_VALUE || conIn == NULL) return;
    INPUT_RECORD record;
    DWORD sent = 0;
    size_t length = strlen(line);
    for (size_t i = 0; i < length; i++) {
        ZeroMemory(&record, sizeof(record));
        record.EventType = KEY_EVENT;
        record.Event.KeyEvent.bKeyDown = TRUE;
        record.Event.KeyEvent.wRepeatCount = 1;
        record.Event.KeyEvent.uChar.AsciiChar = line[i];
        WriteConsoleInputA(conIn, &record, 1, &sent);
        record.Event.KeyEvent.bKeyDown = FALSE;
        WriteConsoleInputA(conIn, &record, 1, &sent);
    }
    ZeroMemory(&record, sizeof(record));
    record.EventType = KEY_EVENT;
    record.Event.KeyEvent.bKeyDown = TRUE;
    record.Event.KeyEvent.wVirtualKeyCode = VK_RETURN;
    record.Event.KeyEvent.wRepeatCount = 1;
    record.Event.KeyEvent.uChar.AsciiChar = '\r';
    WriteConsoleInputA(conIn, &record, 1, &sent);
    record.Event.KeyEvent.bKeyDown = FALSE;
    WriteConsoleInputA(conIn, &record, 1, &sent);
}

/* Reads the whole screen buffer (through a CONOUT$ handle we opened
 * while the child was paused) into dest as plain text lines. */
static void E2E_ScrapeScreen(HANDLE conOut, char* dest, size_t destCap, size_t* destLen)
{
    *destLen = 0;
    if (conOut == INVALID_HANDLE_VALUE || conOut == NULL) return;

    CONSOLE_SCREEN_BUFFER_INFO info;
    if (!GetConsoleScreenBufferInfo(conOut, &info)) return;

    WCHAR cell[512];
    char narrow[1024];
    for (SHORT y = 0; y < info.dwSize.Y && *destLen + 4 < destCap; y++) {
        DWORD got = 0;
        COORD coord = {0, y};
        if (!ReadConsoleOutputCharacterW(conOut, cell, 500, coord, &got)) break;
        cell[got] = L'\0';
        /* Trim trailing blanks the filler cells leave behind. */
        while (got > 0 && cell[got - 1] == L' ') got--;
        if (got == 0) continue;
        int converted = WideCharToMultiByte(CP_UTF8, 0, cell, (int)got,
                                            narrow, sizeof(narrow) - 1, NULL, NULL);
        if (converted <= 0) continue;
        narrow[converted] = '\0';
        size_t room = destCap - *destLen - 2;
        size_t take = (size_t)converted < room ? (size_t)converted : room;
        memcpy(dest + *destLen, narrow, take);
        *destLen += take;
        dest[(*destLen)++] = '\n';
    }
    dest[*destLen] = '\0';
}

static void E2E_BuildCommandLine(const wchar_t* exePath,
    const wchar_t* const* args, int argCount,
    wchar_t* commandLine, size_t commandLineChars)
{
    size_t used = (size_t)swprintf_s(commandLine, commandLineChars, L"\"%ls\"", exePath);
    for (int i = 0; i < argCount && used < commandLineChars; i++) {
        used += (size_t)swprintf_s(commandLine + used, commandLineChars - used,
                                   L" \"%ls\"", args[i]);
    }
}

/*
 * Runs the executable with the given arguments inside `workingDirectory`
 * (the child's CWD, so folderlocker.conf / folderlocker.log land in the
 * test workspace). `inputLines` are queued into the child's console
 * input, one per password prompt. Returns true when launched; check
 * result->timedOut / ->exitCode / ->output afterwards.
 *
 * Debugger usage note: Windows gives a process ONE debug object, and
 * every DEBUG_PROCESS child (plus each child's conhost.exe) attaches to
 * it for the debugger's whole lifetime -- consecutive sessions otherwise
 * drown in each other's stale events (verified empirically). So we use
 * the loader breakpoint purely as a deterministic pause barrier, do the
 * console attach/input work there, then IMMEDIATELY
 * DebugActiveProcessStop() the child and fall back to plain handle
 * waits; any residue events are filtered by pid and drained.
 */
static bool E2E_Run(const wchar_t* exePath, const wchar_t* workingDirectory,
    const wchar_t* const* args, int argCount,
    const char* const* inputLines, int lineCount,
    unsigned long timeoutMs, E2EResult* result)
{
    memset(result, 0, sizeof(*result));
    E2E_EnsureOwnConsoleFreed();

    wchar_t commandLine[4096];
    E2E_BuildCommandLine(exePath, args, argCount, commandLine, 4096);

    STARTUPINFOEXW startupInfo;
    PROCESS_INFORMATION process;
    ZeroMemory(&startupInfo, sizeof(startupInfo));
    ZeroMemory(&process, sizeof(process));

    SIZE_T attributeSize = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &attributeSize);
    PPROC_THREAD_ATTRIBUTE_LIST attributeList =
        (PPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, attributeSize);
    if (!attributeList ||
        !InitializeProcThreadAttributeList(attributeList, 1, 0, &attributeSize)) {
        if (attributeList) {
            HeapFree(GetProcessHeap(), 0, attributeList);
        }
        return false;
    }

    startupInfo.StartupInfo.cb = sizeof(startupInfo);
    startupInfo.lpAttributeList = attributeList;
    startupInfo.StartupInfo.dwFlags = STARTF_USESHOWWINDOW;
    startupInfo.StartupInfo.wShowWindow = SW_HIDE;

    BOOL created = CreateProcessW(exePath, commandLine, NULL, NULL, FALSE,
                                  CREATE_NEW_CONSOLE | DEBUG_PROCESS |
                                      CREATE_UNICODE_ENVIRONMENT,
                                  NULL, workingDirectory,
                                  &startupInfo.StartupInfo, &process);
    DeleteProcThreadAttributeList(attributeList);
    HeapFree(GetProcessHeap(), 0, attributeList);
    if (!created) {
        return false;
    }
    result->launched = true;

    HANDLE conIn = INVALID_HANDLE_VALUE;
    HANDLE conOut = INVALID_HANDLE_VALUE;

    /* Phase 1 (debugged): ride the initial loader breakpoint to get a
     * guaranteed-alive child with a ready console, then release it. */
    DEBUG_EVENT event;
    for (;;) {
        if (!WaitForDebugEvent(&event, 15000)) {
            break; /* child died before initializing or wedged; proceed to plain wait */
        }
        bool isOurBreakpoint =
            event.dwProcessId == process.dwProcessId &&
            event.dwDebugEventCode == EXCEPTION_DEBUG_EVENT &&
            event.u.Exception.ExceptionRecord.ExceptionCode == STATUS_BREAKPOINT &&
            event.u.Exception.dwFirstChance;

        if (!isOurBreakpoint) {
            /* Stale events from earlier sessions, conhost noise, DLL
             * loads, etc.: discard whatever this event belongs to. */
            ContinueDebugEvent(event.dwProcessId, event.dwThreadId, DBG_CONTINUE);
            continue;
        }

        result->attachedToChildConsole = AttachConsole(event.dwProcessId) != FALSE;
        if (result->attachedToChildConsole) {
            conIn = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, 0, NULL);
            conOut = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 NULL, OPEN_EXISTING, 0, NULL);
            if (conIn != INVALID_HANDLE_VALUE) {
                for (int i = 0; i < lineCount; i++) {
                    E2E_FeedLine(conIn, inputLines[i]);
                }
            }
        }
        ContinueDebugEvent(event.dwProcessId, event.dwThreadId, DBG_CONTINUE);
        /* Hand the child back to itself: no further debug events for it. */
        DebugActiveProcessStop(process.dwProcessId);
        break;
    }

    /* Phase 2 (plain): wait like a normal parent. */
    DWORD waitResult = WaitForSingleObject(process.hProcess, timeoutMs);
    if (waitResult == WAIT_TIMEOUT) {
        result->timedOut = true;
        /*
         * Detach BEFORE killing: a child terminated while blocked inside a
         * console operation leaves conhost's conversation with it wedged,
         * and ANY subsequent synchronous console call from another attached
         * process (GetConsoleScreenBufferInfo, Read..., even FreeConsole)
         * then deadlocks (verified empirically). Normal-exit children are
         * unaffected. Timed-out runs therefore surrender output capture.
         */
        if (conIn != INVALID_HANDLE_VALUE) CloseHandle(conIn);
        if (conOut != INVALID_HANDLE_VALUE) CloseHandle(conOut);
        conIn = INVALID_HANDLE_VALUE;
        conOut = INVALID_HANDLE_VALUE;
        if (result->attachedToChildConsole) {
            FreeConsole();
            result->attachedToChildConsole = false;
        }
        TerminateProcess(process.hProcess, (UINT)-1);
        WaitForSingleObject(process.hProcess, 5000);
    }

    DWORD exitCode = (DWORD)-1;
    GetExitCodeProcess(process.hProcess, &exitCode);
    result->exitCode = exitCode;

    /* Our CONOUT$ keeps the dead console's screen buffer readable. */
    E2E_ScrapeScreen(conOut, result->output, E2E_OUTPUT_CAP - 1, &result->outputLength);

    if (conIn != INVALID_HANDLE_VALUE) CloseHandle(conIn);
    if (conOut != INVALID_HANDLE_VALUE) CloseHandle(conOut);
    if (result->attachedToChildConsole) FreeConsole();

    /* Flush any residue (e.g., a late conhost exit) off the process-wide
     * debug object so the next session starts clean. */
    for (int drained = 0; drained < 64; drained++) {
        if (!WaitForDebugEvent(&event, 200)) break;
        ContinueDebugEvent(event.dwProcessId, event.dwThreadId, DBG_CONTINUE);
    }

    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return true;
}

/*
 * Resolves FolderLocker.exe relative to THIS tests executable so both
 * Debug and Release work without hardcoding one configuration:
 *   1. sibling of FolderLockerTests.exe   (solution build layout:
 *      build\<cfg>\x64\ holds both exes), else
 *   2. walk up ancestors looking for <ancestor>\build\<cfg>\x64\FolderLocker.exe
 *      (project-only build layout: tests\build\<cfg>\x64\).
 * The chosen path is printed so a stale binary can never go silently
 * unnoticed; a missing executable is reported loudly instead of skipped.
 */
static bool E2E_ResolveCliExe(wchar_t* outPath, size_t outChars)
{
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
    *slash = L'\0'; /* directory containing FolderLockerTests.exe */

    swprintf_s(outPath, outChars, L"%ls\\FolderLocker.exe", candidate);
    if (GetFileAttributesW(outPath) != INVALID_FILE_ATTRIBUTES) {
        wprintf(L"[e2e] using CLI executable: %ls\n", outPath);
        fflush(stdout);
        return true;
    }

    for (int depth = 0; depth < 8; depth++) {
        slash = wcsrchr(candidate, L'\\');
        if (!slash) break;
        *slash = L'\0';
        swprintf_s(outPath, outChars, L"%ls\\build\\%ls\\x64\\FolderLocker.exe",
                   candidate, configuration);
        if (GetFileAttributesW(outPath) != INVALID_FILE_ATTRIBUTES) {
            wprintf(L"[e2e] using CLI executable: %ls\n", outPath);
            fflush(stdout);
            return true;
        }
    }
    fwprintf(stderr, L"[e2e] FATAL: could not locate build\\%ls\\x64\\FolderLocker.exe "
                     L"relative to %ls -- build the solution first.\n", configuration, testsExe);
    return false;
}

static bool E2E_OutputContains(const E2EResult* result, const char* needle)
{
    return result->outputLength > 0 && strstr(result->output, needle) != NULL;
}

#endif /* FOLDERLOCKER_TEST_E2E_PROC_H */
