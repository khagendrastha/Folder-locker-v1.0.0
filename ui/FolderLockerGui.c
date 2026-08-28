#include <windows.h>
#include <commdlg.h>
#include <shlobj.h>
#include <commctrl.h>
#include <pathcch.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../src/app_service.h"
#include "../password/password_types.h"
#include "../crypto/secure_mem.h"
#include "../config/config.h"
#include "../logging/logger.h"
#include "../include/version.h"

#define IDC_SOURCE 101
#define IDC_CONTAINER 102
#define IDC_DESTINATION 103
#define IDC_CURRENT 104
#define IDC_NEW 105
#define IDC_CONFIRM 106
#define IDC_DELETE 107
#define IDC_LOCK 108
#define IDC_UNLOCK 109
#define IDC_CHANGE 110
#define IDC_STATUS 111
#define WM_FL_DONE (WM_APP + 1)
#define WM_FL_PROGRESS (WM_APP + 2)
#define PASSWORD_BUFFER_SIZE (FL_PASSWORD_MAX_LEN + 1)

typedef enum Operation { OP_LOCK, OP_UNLOCK, OP_CHANGE } Operation;
typedef struct WorkItem {
    HWND window; Operation operation; bool deleteOriginal;
    wchar_t source[FL_MAX_EXTENDED_PATH], container[FL_MAX_EXTENDED_PATH], destination[FL_MAX_EXTENDED_PATH];
    char current[PASSWORD_BUFFER_SIZE], newPassword[PASSWORD_BUFFER_SIZE];
    FolderLockerConfig config; int result; int error;
} WorkItem;

static HWND controls[7];
static FolderLockerConfig guiConfig;
static volatile LONG guiBusy = 0;
static wchar_t lastAutoContainer[FL_MAX_EXTENDED_PATH];
static wchar_t lastSource[FL_MAX_EXTENDED_PATH];

static void AutoPopulateContainer(const wchar_t* sourcePath)
{
    if (sourcePath == NULL || sourcePath[0] == L'\0') return;
    wchar_t container[FL_MAX_EXTENDED_PATH];
    if (wcslen(sourcePath) + 5 >= FL_MAX_EXTENDED_PATH) return;
    wcscpy_s(container, FL_MAX_EXTENDED_PATH, sourcePath);
    PathCchRemoveFileSpec(container, FL_MAX_EXTENDED_PATH);
    size_t dirLen = wcslen(container);
    if (dirLen > 0 && container[dirLen - 1] != L'\\') {
        if (dirLen + 1 >= FL_MAX_EXTENDED_PATH) return;
        container[dirLen] = L'\\';
        container[dirLen + 1] = L'\0';
    }
    const wchar_t* baseName = sourcePath + wcslen(container);
    if (baseName[0] == L'\0') return;
    if (wcslen(container) + wcslen(baseName) + 5 >= FL_MAX_EXTENDED_PATH) return;
    wcscat_s(container, FL_MAX_EXTENDED_PATH, baseName);
    wcscat_s(container, FL_MAX_EXTENDED_PATH, L".flkr");
    wchar_t currentContainer[FL_MAX_EXTENDED_PATH];
    GetWindowTextW(controls[1], currentContainer, FL_MAX_EXTENDED_PATH);
    if (wcscmp(currentContainer, lastAutoContainer) == 0 || currentContainer[0] == L'\0') {
        SetWindowTextW(controls[1], container);
    }
    wcscpy_s(lastAutoContainer, FL_MAX_EXTENDED_PATH, container);
}

static void SetStatus(const wchar_t* text) { SetWindowTextW(controls[6], text); }
static void ServiceError(FolderLockerError error, void* context) { WorkItem* item = (WorkItem*)context; item->error = (int)error; }
static const wchar_t* ErrorText(int result)
{
    switch (result) {
        case FL_EXIT_INVALID_ARGUMENTS: return L"Invalid arguments or password input.";
        case FL_EXIT_SOURCE_NOT_FOUND: return L"The selected source folder or container does not exist.";
        case FL_EXIT_SOURCE_NOT_DIRECTORY: return L"The selected source path is not a directory.";
        case FL_EXIT_DESTINATION_EXISTS: return L"The selected destination already exists.";
        case FL_EXIT_INVALID_EXTENSION: return L"The container path must use the .flkr extension.";
        case FL_EXIT_PATH_CONFLICT: return L"The selected paths conflict or the container is inside the source folder.";
        case FL_EXIT_DUPLICATE_OPERATION: return L"Source folder already has the requested associated container; refusing duplicate lock.";
        case FL_EXIT_AUTHENTICATION: return L"The password is incorrect.";
        case FL_EXIT_WEAK_PASSWORD: return L"The new password does not meet the minimum policy (at least 8 characters, not a common password).";
        case FL_EXIT_INTEGRITY: return L"Container authentication or integrity verification failed.";
        case FL_EXIT_FILESYSTEM: return L"A filesystem operation failed. Check paths and permissions.";
        case FL_EXIT_CONFIGURATION: return L"The configuration file is invalid.";
        default: return L"The operation failed unexpectedly.";
    }
}
static void Progress(FolderLockerStage stage, unsigned int percent, void* context)
{ WorkItem* item = (WorkItem*)context; (void)percent; PostMessageW(item->window, WM_FL_PROGRESS, (WPARAM)stage, 0); }
static DWORD WINAPI Worker(void* argument)
{
    WorkItem* item = (WorkItem*)argument; FolderLockerServiceOptions options = {&item->config, Progress, item, ServiceError, item};
    if (item->operation == OP_LOCK) item->result = FolderLockerService_Lock(item->source, item->container, item->deleteOriginal, item->newPassword, sizeof(item->newPassword), &options);
    else if (item->operation == OP_UNLOCK) item->result = FolderLockerService_Unlock(item->container, item->destination, item->current, sizeof(item->current), &options);
    else item->result = FolderLockerService_ChangePassword(item->container, item->current, sizeof(item->current), item->newPassword, sizeof(item->newPassword), &options);
    SecureMem_Zero(item->current, sizeof(item->current)); SecureMem_Zero(item->newPassword, sizeof(item->newPassword));
    PostMessageW(item->window, WM_FL_DONE, 0, (LPARAM)item); return 0;
}
static void EnableActions(BOOL enabled) { EnableWindow(GetDlgItem(GetParent(controls[0]), IDC_LOCK), enabled); EnableWindow(GetDlgItem(GetParent(controls[0]), IDC_UNLOCK), enabled); EnableWindow(GetDlgItem(GetParent(controls[0]), IDC_CHANGE), enabled); }
static void Browse(HWND owner, HWND edit, BOOL folder)
{
    if (folder) {
        BROWSEINFOW info = {0}; wchar_t display[MAX_PATH]; info.hwndOwner = owner; info.pszDisplayName = display; info.lpszTitle = L"Select folder"; info.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
        LPITEMIDLIST list = SHBrowseForFolderW(&info); if (list) { wchar_t path[FL_MAX_EXTENDED_PATH]; if (SHGetPathFromIDListW(list, path)) { SetWindowTextW(edit, path); if (edit == controls[0]) AutoPopulateContainer(path); } CoTaskMemFree(list); }
    } else {
        OPENFILENAMEW dialog = {0}; wchar_t path[FL_MAX_EXTENDED_PATH] = {0}; dialog.lStructSize = sizeof(dialog); dialog.hwndOwner = owner; dialog.lpstrFile = path; dialog.nMaxFile = FL_MAX_EXTENDED_PATH; dialog.lpstrFilter = L"FolderLocker containers (*.flkr)\0*.flkr\0All files\0*.*\0"; dialog.lpstrDefExt = L"flkr"; dialog.Flags = OFN_PATHMUSTEXIST | OFN_HIDEREADONLY; if (GetSaveFileNameW(&dialog)) SetWindowTextW(edit, path);
    }
}
static void Start(HWND window, Operation operation)
{
    WorkItem* item = (WorkItem*)calloc(1, sizeof(*item)); if (!item) { SetStatus(L"Out of memory."); return; }
    item->window = window; item->operation = operation; item->deleteOriginal = IsDlgButtonChecked(window, IDC_DELETE) == BST_CHECKED; item->config = guiConfig;
    GetWindowTextW(controls[0], item->source, FL_MAX_EXTENDED_PATH); GetWindowTextW(controls[1], item->container, FL_MAX_EXTENDED_PATH); GetWindowTextW(controls[2], item->destination, FL_MAX_EXTENDED_PATH);
    GetWindowTextA(controls[3], item->current, (int)sizeof(item->current)); GetWindowTextA(controls[4], item->newPassword, (int)sizeof(item->newPassword));
    char confirmation[PASSWORD_BUFFER_SIZE]; GetWindowTextA(controls[5], confirmation, (int)sizeof(confirmation));
    if (operation == OP_LOCK || operation == OP_CHANGE) { if (strcmp(item->newPassword, confirmation) != 0) { SecureMem_Zero(item, sizeof(*item)); free(item); SecureMem_Zero(confirmation, sizeof(confirmation)); SetWindowTextA(controls[4], ""); SetWindowTextA(controls[5], ""); SetStatus(L"New passwords do not match."); return; } }
    SecureMem_Zero(confirmation, sizeof(confirmation));
    EnableActions(FALSE); SetStatus(L"Working...");
    if (InterlockedCompareExchange(&guiBusy, 1, 0) != 0) { EnableActions(TRUE); SecureMem_Zero(item, sizeof(*item)); free(item); SetStatus(L"Another operation is already running."); return; }
    HANDLE thread = CreateThread(NULL, 0, Worker, item, 0, NULL); if (thread) CloseHandle(thread); else { InterlockedExchange(&guiBusy, 0); EnableActions(TRUE); SecureMem_Zero(item, sizeof(*item)); free(item); SetStatus(L"Could not start worker thread."); }
}
static LRESULT CALLBACK WindowProc(HWND window, UINT message, WPARAM wParam, LPARAM lParam)
{
    if (message == WM_COMMAND && HIWORD(wParam) == BN_CLICKED) {
        switch (LOWORD(wParam)) { case IDC_LOCK: Start(window, OP_LOCK); return 0; case IDC_UNLOCK: Start(window, OP_UNLOCK); return 0; case IDC_CHANGE: Start(window, OP_CHANGE); return 0; case 120: Browse(window, controls[0], TRUE); return 0; case 121: Browse(window, controls[1], FALSE); return 0; case 122: Browse(window, controls[2], TRUE); return 0; }
    } else if (message == WM_FL_PROGRESS) {
        const wchar_t* text = L"Working...";
        switch ((FolderLockerStage)wParam) {
            case FL_STAGE_VALIDATING: text = L"Validating..."; break;
            case FL_STAGE_DERIVING_KEYS: text = L"Deriving keys..."; break;
            case FL_STAGE_SCANNING: text = L"Scanning and processing source folder..."; break;
            case FL_STAGE_ENCRYPTING: text = L"Encrypting container..."; break;
            case FL_STAGE_VERIFYING: text = L"Verifying container..."; break;
            case FL_STAGE_RESTORING: text = L"Restoring folder..."; break;
            case FL_STAGE_CHANGING_PASSWORD: text = L"Changing password..."; break;
            case FL_STAGE_COMPLETE: text = L"Operation complete."; break;
        }
        SetStatus(text); return 0;
    } else if (message == WM_FL_DONE) {
        WorkItem* item = (WorkItem*)lParam; InterlockedExchange(&guiBusy, 0); EnableActions(TRUE);
        SetWindowTextA(controls[3], ""); SetWindowTextA(controls[4], ""); SetWindowTextA(controls[5], "");
        if (item->result == 0) SetStatus(L"Operation completed successfully.");
        else if (item->error == FL_ERROR_REPARSE_POINT) SetStatus(L"Lock aborted: the source folder contains a symbolic link, junction, or other reparse point. These entries are not supported.");
        else if (item->error == FL_ERROR_SECURE_DELETE_UNSUPPORTED) SetStatus(L"Delete-original refused: this copy-on-write volume (e.g. ReFS/Dev Drive) cannot honor a secure overwrite. Container kept, original untouched.");
        else if (item->error == FL_ERROR_FILESYSTEM) SetStatus(L"Operation failed: a source file could not be read (in use by another program, or access denied). Close it and retry; check folderlocker.log for the exact path.");
        else SetStatus(ErrorText(item->result));
        free(item); return 0;
    } else if (message == WM_CLOSE && InterlockedCompareExchange(&guiBusy, 0, 0) != 0) { MessageBoxW(window, L"Wait for the current operation to finish.", L"Operation in progress", MB_OK | MB_ICONINFORMATION); return 0; }
    else if (message == WM_DESTROY) { PostQuitMessage(0); return 0; }
    return DefWindowProcW(window, message, wParam, lParam);
}
int WINAPI wWinMain(HINSTANCE instance, HINSTANCE previous, PWSTR commandLine, int show)
{
    (void)previous; (void)commandLine; INITCOMMONCONTROLSEX common = {sizeof(common), ICC_STANDARD_CLASSES}; InitCommonControlsEx(&common);
    wchar_t exeDir[FL_MAX_EXTENDED_PATH] = {0};
    GetModuleFileNameW(NULL, exeDir, FL_MAX_EXTENDED_PATH);
    PathCchRemoveFileSpec(exeDir, FL_MAX_EXTENDED_PATH);
    wchar_t configPathW[FL_MAX_EXTENDED_PATH] = {0};
    PathCchCombine(configPathW, FL_MAX_EXTENDED_PATH, exeDir, L"folderlocker.conf");
    Config_SetDefaults(&guiConfig); ConfigStatus configStatus = Config_Load(configPathW, &guiConfig);
    if (configStatus != CONFIG_OK && configStatus != CONFIG_ERR_NOT_FOUND) { MessageBoxW(NULL, L"Invalid folderlocker.conf.", L"FolderLocker", MB_OK | MB_ICONERROR); return 1; }
    wchar_t logPathW[FL_MAX_EXTENDED_PATH] = {0};
    PathCchCombine(logPathW, FL_MAX_EXTENDED_PATH, exeDir, L"folderlocker.log");
    char logPathA[FL_MAX_EXTENDED_PATH] = {0};
    size_t logConv = 0;
    wcstombs_s(&logConv, logPathA, sizeof(logPathA), logPathW, _TRUNCATE);
    if (!Logger_Init(logPathA, guiConfig.minLogLevel)) { MessageBoxW(NULL, L"Could not open the log file.", L"FolderLocker", MB_OK | MB_ICONERROR); return 1; }
    WNDCLASSW klass = {0}; klass.hInstance = instance; klass.lpfnWndProc = WindowProc; klass.lpszClassName = L"FolderLockerGui"; klass.hCursor = LoadCursor(NULL, IDC_ARROW); RegisterClassW(&klass);
    wchar_t windowTitle[128]; swprintf_s(windowTitle, 128, L"FolderLocker v%S", FL_VERSION_STRING);
    HWND window = CreateWindowExW(0, klass.lpszClassName, windowTitle, WS_OVERLAPPEDWINDOW & ~WS_MAXIMIZEBOX, CW_USEDEFAULT, CW_USEDEFAULT, 620, 390, NULL, NULL, instance, NULL); if (!window) return 1;
    const wchar_t* labels[] = {L"Source folder", L"Container (.flkr)", L"Destination folder", L"Current password", L"New password", L"Confirm new password"}; int ids[] = {IDC_SOURCE, IDC_CONTAINER, IDC_DESTINATION, IDC_CURRENT, IDC_NEW, IDC_CONFIRM};
    for (int i = 0; i < 6; i++) { CreateWindowW(L"STATIC", labels[i], WS_CHILD | WS_VISIBLE, 18, 18 + i * 42, 140, 24, window, NULL, instance, NULL); controls[i] = CreateWindowExW(i >= 3 ? WS_EX_CLIENTEDGE : 0, L"EDIT", L"", WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL | (i >= 3 ? ES_PASSWORD : 0), 160, 14 + i * 42, 350, 27, window, (HMENU)(INT_PTR)ids[i], instance, NULL); }
    CreateWindowW(L"BUTTON", L"Browse", WS_CHILD | WS_VISIBLE, 515, 14, 75, 27, window, (HMENU)120, instance, NULL); CreateWindowW(L"BUTTON", L"Browse", WS_CHILD | WS_VISIBLE, 515, 56, 75, 27, window, (HMENU)121, instance, NULL); CreateWindowW(L"BUTTON", L"Browse", WS_CHILD | WS_VISIBLE, 515, 98, 75, 27, window, (HMENU)122, instance, NULL);
    CreateWindowW(L"BUTTON", L"Delete original after verification (overwrite is best effort)", WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX, 160, 270, 430, 24, window, (HMENU)IDC_DELETE, instance, NULL);
    CreateWindowW(L"BUTTON", L"Lock", WS_CHILD | WS_VISIBLE, 18, 305, 110, 30, window, (HMENU)IDC_LOCK, instance, NULL); CreateWindowW(L"BUTTON", L"Unlock", WS_CHILD | WS_VISIBLE, 140, 305, 110, 30, window, (HMENU)IDC_UNLOCK, instance, NULL); CreateWindowW(L"BUTTON", L"Change Password", WS_CHILD | WS_VISIBLE, 262, 305, 140, 30, window, (HMENU)IDC_CHANGE, instance, NULL); controls[6] = CreateWindowW(L"STATIC", L"Ready.", WS_CHILD | WS_VISIBLE, 18, 345, 570, 24, window, (HMENU)IDC_STATUS, instance, NULL);
    ShowWindow(window, show); UpdateWindow(window); MSG message; while (GetMessageW(&message, NULL, 0, 0) > 0) { TranslateMessage(&message); DispatchMessageW(&message); } Logger_Shutdown(); return (int)message.wParam;
}
