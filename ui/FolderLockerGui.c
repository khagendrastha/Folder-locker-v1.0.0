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

/* ------------------------------------------------------------------ */
/* Control identifiers (kept stable so command dispatch is unchanged). */
/* ------------------------------------------------------------------ */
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
#define IDC_TAB 130
#define IDC_BROWSE_SOURCE 120
#define IDC_BROWSE_CONTAINER 121
#define IDC_BROWSE_DESTINATION 122

#define WM_FL_DONE (WM_APP + 1)
#define WM_FL_PROGRESS (WM_APP + 2)
#define PASSWORD_BUFFER_SIZE (FL_PASSWORD_MAX_LEN + 1)

/* ------------------------------------------------------------------ */
/* Centralized design constants (single source of truth for layout).    */
/* ------------------------------------------------------------------ */
#define WINDOW_W        600
#define WINDOW_H        580
#define UI_MARGIN       24
#define UI_GAP          12
#define UI_LABEL_H      16
#define UI_FIELD_H      32
#define UI_BTN_H        32
#define UI_PRIMARY_H    36
#define UI_PRIMARY_W    200
#define UI_ROW          62                 /* vertical pitch: label + field */

#define UI_TITLE_X      UI_MARGIN
#define UI_TITLE_Y      12
#define UI_TITLE_H      30
#define UI_SUB_Y        44
#define UI_TAB_X        (UI_MARGIN - 4)
#define UI_TAB_Y        64
#define UI_TAB_H        30
#define UI_TAB_W        (WINDOW_W - 2 * UI_TAB_X)
#define UI_CONTENT_TOP  100

#define UI_LABEL_X      UI_MARGIN
#define UI_LABEL_W      352
#define UI_INPUT_X      UI_MARGIN
#define UI_INPUT_W      352
#define UI_BROWSE_X     (UI_INPUT_X + UI_INPUT_W + UI_GAP)
#define UI_BROWSE_W     96

#define UI_DELETE_X     UI_INPUT_X
#define UI_DELETE_W     (UI_INPUT_W + UI_GAP + UI_BROWSE_W)
#define UI_PRIMARY_X    ((WINDOW_W - UI_PRIMARY_W) / 2)
#define UI_ACTION_Y     (UI_CONTENT_TOP + 5 * UI_ROW)   /* single shared action-button slot */

#define UI_STATUS_HEAD_Y 460
#define UI_STATUS_TEXT_Y 482
#define UI_STATUS_X     UI_MARGIN
#define UI_STATUS_W     (WINDOW_W - 2 * UI_MARGIN)

/* Progress bar + percentage, integrated beneath the Status text. */
#define UI_PROG_Y       (UI_STATUS_TEXT_Y + 42)
#define UI_PROG_H       16
#define UI_PERCENT_W    52
#define UI_PROG_X       UI_MARGIN
#define UI_PROG_W       (WINDOW_W - 2 * UI_MARGIN - UI_PERCENT_W - UI_GAP)
#define UI_PERCENT_X    (UI_MARGIN + UI_PROG_W + UI_GAP)
#define UI_PERCENT_Y    (UI_PROG_Y - 2)

/* ------------------------------------------------------------------ */
/* Operation mode index (matches tab order).                            */
/* ------------------------------------------------------------------ */
enum { MODE_LOCK = 0, MODE_UNLOCK = 1, MODE_CHANGE = 2 };

typedef enum Operation { OP_LOCK, OP_UNLOCK, OP_CHANGE } Operation;
typedef struct WorkItem {
    HWND window; Operation operation; bool deleteOriginal;
    wchar_t source[FL_MAX_EXTENDED_PATH], container[FL_MAX_EXTENDED_PATH], destination[FL_MAX_EXTENDED_PATH];
    char current[PASSWORD_BUFFER_SIZE], newPassword[PASSWORD_BUFFER_SIZE];
    FolderLockerConfig config; int result; int error;
} WorkItem;

/* ------------------------------------------------------------------ */
/* Global control handles.                                             */
/*   controls[0]=source  [1]=container  [2]=destination  [3]=current   */
/*   controls[4]=new     [5]=confirm    [6]=status                     */
/* ------------------------------------------------------------------ */
static HWND controls[7];
static HWND labels[6];          /* same field order as controls[0..5] */
static HWND browseBtns[3];      /* source, container, destination      */
static HWND lockBtn, unlockBtn, changeBtn, deleteCheck, tabCtrl;
static HWND progressBar, percentLabel;
static HFONT gFontTitle, gFontHeading, gFontBody;
static UINT gMode = MODE_LOCK;

static FolderLockerConfig guiConfig;
static volatile LONG guiBusy = 0;
static wchar_t lastAutoContainer[FL_MAX_EXTENDED_PATH];
static wchar_t lastAutoDestination[FL_MAX_EXTENDED_PATH];
static wchar_t lastSource[FL_MAX_EXTENDED_PATH];

/* ------------------------------------------------------------------ */
/* LOCK: automatic container generation (FROZEN LOGIC).                */
/* <parent>\<source-folder-name>.flkr  populated into the Container    */
/* field, guarded by the manual-override protection via               */
/* lastAutoContainer.                                                  */
/* ------------------------------------------------------------------ */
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

/* ------------------------------------------------------------------ */
/* UNLOCK: automatic destination generation (FROZEN LOGIC).            */
/* <container-parent>\<container-base-name>  populated into the        */
/* Destination field, guarded by the manual-override protection via    */
/* lastAutoDestination.                                                */
/* ------------------------------------------------------------------ */
static void AutoPopulateDestinationFromContainer(const wchar_t* containerPath)
{
    if (containerPath == NULL || containerPath[0] == L'\0') return;
    if (wcslen(containerPath) >= FL_MAX_EXTENDED_PATH) return;
    wchar_t dest[FL_MAX_EXTENDED_PATH];
    wcscpy_s(dest, FL_MAX_EXTENDED_PATH, containerPath);
    const wchar_t* dot = wcsrchr(dest, L'.');
    if (dot == NULL || dot == dest) return;
    if (_wcsicmp(dot, L".flkr") != 0) return;
    size_t baseLen = (size_t)(dot - dest);
    if (baseLen >= FL_MAX_EXTENDED_PATH) return;
    dest[baseLen] = L'\0';
    wchar_t currentDest[FL_MAX_EXTENDED_PATH];
    GetWindowTextW(controls[2], currentDest, FL_MAX_EXTENDED_PATH);
    if (wcscmp(currentDest, lastAutoDestination) == 0 || currentDest[0] == L'\0') {
        SetWindowTextW(controls[2], dest);
    }
    wcscpy_s(lastAutoDestination, FL_MAX_EXTENDED_PATH, dest);
}

/* ------------------------------------------------------------------ */
static void SetStatus(const wchar_t* text) { SetWindowTextW(controls[6], text); }
static void SetProgress(unsigned int percent)
{
    unsigned int p = percent;
    if (p > 100) p = 100;
    SendMessageW(progressBar, PBM_SETPOS, (WPARAM)p, 0);
    wchar_t buf[16];
    swprintf_s(buf, 16, L"%u%%", p);
    SetWindowTextW(percentLabel, buf);
}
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
{ WorkItem* item = (WorkItem*)context; PostMessageW(item->window, WM_FL_PROGRESS, (WPARAM)stage, (LPARAM)percent); }
static DWORD WINAPI Worker(void* argument)
{
    WorkItem* item = (WorkItem*)argument; FolderLockerServiceOptions options = {&item->config, Progress, item, ServiceError, item};
    if (item->operation == OP_LOCK) item->result = FolderLockerService_Lock(item->source, item->container, item->deleteOriginal, item->newPassword, sizeof(item->newPassword), &options);
    else if (item->operation == OP_UNLOCK) item->result = FolderLockerService_Unlock(item->container, item->destination, item->current, sizeof(item->current), &options);
    else item->result = FolderLockerService_ChangePassword(item->container, item->current, sizeof(item->current), item->newPassword, sizeof(item->newPassword), &options);
    SecureMem_Zero(item->current, sizeof(item->current)); SecureMem_Zero(item->newPassword, sizeof(item->newPassword));
    PostMessageW(item->window, WM_FL_DONE, 0, (LPARAM)item); return 0;
}
static void EnableActions(BOOL enabled) { EnableWindow(lockBtn, enabled); EnableWindow(unlockBtn, enabled); EnableWindow(changeBtn, enabled); }

/* Disable the whole interface while an operation is running. */
static void SetBusy(BOOL busy)
{
    EnableActions(!busy);
    for (int i = 0; i < 6; i++) EnableWindow(controls[i], !busy);
    for (int i = 0; i < 3; i++) EnableWindow(browseBtns[i], !busy);
    EnableWindow(deleteCheck, !busy);
    EnableWindow(tabCtrl, !busy);
}

static void Browse(HWND owner, HWND edit, BOOL folder)
{
    if (folder) {
        BROWSEINFOW info = {0}; wchar_t display[MAX_PATH]; info.hwndOwner = owner; info.pszDisplayName = display; info.lpszTitle = L"Select folder"; info.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
        LPITEMIDLIST list = SHBrowseForFolderW(&info); if (list) { wchar_t path[FL_MAX_EXTENDED_PATH]; if (SHGetPathFromIDListW(list, path)) { SetWindowTextW(edit, path); if (edit == controls[0]) AutoPopulateContainer(path); } CoTaskMemFree(list); }
    } else {
        OPENFILENAMEW dialog = {0}; wchar_t path[FL_MAX_EXTENDED_PATH] = {0}; dialog.lStructSize = sizeof(dialog); dialog.hwndOwner = owner; dialog.lpstrFile = path; dialog.nMaxFile = FL_MAX_EXTENDED_PATH; dialog.lpstrFilter = L"FolderLocker containers (*.flkr)\0*.flkr\0All files\0*.*\0"; dialog.lpstrDefExt = L"flkr"; dialog.Flags = OFN_PATHMUSTEXIST | OFN_HIDEREADONLY; if (GetSaveFileNameW(&dialog)) { SetWindowTextW(edit, path); if (edit == controls[1]) AutoPopulateDestinationFromContainer(path); }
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
    SetStatus(L"Working..."); SetBusy(TRUE);
    if (InterlockedCompareExchange(&guiBusy, 1, 0) != 0) { SetBusy(FALSE); SecureMem_Zero(item, sizeof(*item)); free(item); SetStatus(L"Another operation is already running."); return; }
    SetProgress(0);
    HANDLE thread = CreateThread(NULL, 0, Worker, item, 0, NULL); if (thread) CloseHandle(thread); else { InterlockedExchange(&guiBusy, 0); SetBusy(FALSE); SecureMem_Zero(item, sizeof(*item)); free(item); SetStatus(L"Could not start worker thread."); }
}

/* ------------------------------------------------------------------ */
/* Layout helpers: position a label + edit (+optional browse) at row. */
/* ------------------------------------------------------------------ */
static void PlaceField(int row, HWND label, HWND edit, HWND browse)
{
    int ly = UI_CONTENT_TOP + row * UI_ROW;
    int ey = ly + UI_LABEL_H + 4;
    SetWindowPos(label, NULL, UI_LABEL_X, ly, UI_LABEL_W, UI_LABEL_H, SWP_NOZORDER | SWP_NOACTIVATE);
    ShowWindow(label, SW_SHOW);
    SetWindowPos(edit, NULL, UI_INPUT_X, ey, UI_INPUT_W, UI_FIELD_H, SWP_NOZORDER | SWP_NOACTIVATE);
    ShowWindow(edit, SW_SHOW);
    if (browse) { SetWindowPos(browse, NULL, UI_BROWSE_X, ey, UI_BROWSE_W, UI_BTN_H, SWP_NOZORDER | SWP_NOACTIVATE); ShowWindow(browse, SW_SHOW); }
}

/* Establish the keyboard tab order for the active mode. Visible/enabled
 * controls only; inactive-mode controls are hidden and disabled. */
static void SetTabOrder(UINT mode)
{
    HWND order[16]; int n = 0;
    if (mode == MODE_LOCK) {
        order[n++] = controls[0]; order[n++] = browseBtns[0];
        order[n++] = controls[1]; order[n++] = browseBtns[1];
        order[n++] = controls[4]; order[n++] = controls[5];
        order[n++] = deleteCheck; order[n++] = lockBtn;
    } else if (mode == MODE_UNLOCK) {
        order[n++] = controls[1]; order[n++] = browseBtns[1];
        order[n++] = controls[2]; order[n++] = browseBtns[2];
        order[n++] = controls[3]; order[n++] = unlockBtn;
    } else {
        order[n++] = controls[1]; order[n++] = browseBtns[1];
        order[n++] = controls[3]; order[n++] = controls[4];
        order[n++] = controls[5]; order[n++] = changeBtn;
    }
    order[n++] = controls[6];
    for (int i = 1; i < n; i++)
        SetWindowPos(order[i], order[i - 1], 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_NOOWNERZORDER);
}

/* Switch the operation area between LOCK / UNLOCK / CHANGE PASSWORD.
 * Controls are created once and toggled, never destroyed. */
static void LayoutMode(UINT mode)
{
    gMode = (UINT)mode;
    for (int i = 0; i < 6; i++) { ShowWindow(labels[i], SW_HIDE); ShowWindow(controls[i], SW_HIDE); }
    for (int i = 0; i < 3; i++) ShowWindow(browseBtns[i], SW_HIDE);
    ShowWindow(deleteCheck, SW_HIDE);
    ShowWindow(lockBtn, SW_HIDE); ShowWindow(unlockBtn, SW_HIDE); ShowWindow(changeBtn, SW_HIDE);

    if (mode == MODE_LOCK) {
        PlaceField(0, labels[0], controls[0], browseBtns[0]);   /* source */
        PlaceField(1, labels[1], controls[1], browseBtns[1]);   /* container */
        PlaceField(2, labels[4], controls[4], NULL);            /* password */
        PlaceField(3, labels[5], controls[5], NULL);            /* confirm */
        SetWindowPos(deleteCheck, NULL, UI_DELETE_X, UI_CONTENT_TOP + 4 * UI_ROW, UI_DELETE_W, UI_LABEL_H + 10, SWP_NOZORDER | SWP_NOACTIVATE);
        ShowWindow(deleteCheck, SW_SHOW);
        SetWindowPos(lockBtn, NULL, UI_PRIMARY_X, UI_ACTION_Y, UI_PRIMARY_W, UI_PRIMARY_H, SWP_NOZORDER | SWP_NOACTIVATE);
        ShowWindow(lockBtn, SW_SHOW);
        SetTabOrder(MODE_LOCK);
    } else if (mode == MODE_UNLOCK) {
        PlaceField(0, labels[1], controls[1], browseBtns[1]);   /* container */
        PlaceField(1, labels[2], controls[2], browseBtns[2]);   /* destination */
        PlaceField(2, labels[3], controls[3], NULL);            /* password */
        SetWindowPos(unlockBtn, NULL, UI_PRIMARY_X, UI_ACTION_Y, UI_PRIMARY_W, UI_PRIMARY_H, SWP_NOZORDER | SWP_NOACTIVATE);
        ShowWindow(unlockBtn, SW_SHOW);
        SetTabOrder(MODE_UNLOCK);
    } else {
        PlaceField(0, labels[1], controls[1], browseBtns[1]);   /* container */
        PlaceField(1, labels[3], controls[3], NULL);            /* current */
        PlaceField(2, labels[4], controls[4], NULL);            /* new */
        PlaceField(3, labels[5], controls[5], NULL);            /* confirm */
        SetWindowPos(changeBtn, NULL, UI_PRIMARY_X, UI_ACTION_Y, UI_PRIMARY_W, UI_PRIMARY_H, SWP_NOZORDER | SWP_NOACTIVATE);
        ShowWindow(changeBtn, SW_SHOW);
        SetTabOrder(MODE_CHANGE);
    }

    SetFocus(mode == MODE_LOCK ? controls[0] : controls[1]);
}

static LRESULT CALLBACK WindowProc(HWND window, UINT message, WPARAM wParam, LPARAM lParam)
{
    if (message == WM_COMMAND && HIWORD(wParam) == BN_CLICKED) {
        switch (LOWORD(wParam)) { case IDC_LOCK: Start(window, OP_LOCK); return 0; case IDC_UNLOCK: Start(window, OP_UNLOCK); return 0; case IDC_CHANGE: Start(window, OP_CHANGE); return 0; case IDC_BROWSE_SOURCE: Browse(window, controls[0], TRUE); return 0; case IDC_BROWSE_CONTAINER: Browse(window, controls[1], FALSE); return 0; case IDC_BROWSE_DESTINATION: Browse(window, controls[2], TRUE); return 0; }
    } else if (message == WM_NOTIFY) {
        NMHDR* header = (NMHDR*)lParam;
        if (header->idFrom == IDC_TAB && header->code == TCN_SELCHANGE) { LayoutMode((UINT)TabCtrl_GetCurSel(tabCtrl)); return 0; }
        return 0;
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
        SetStatus(text); SetProgress((unsigned int)lParam); return 0;
    } else if (message == WM_FL_DONE) {
        WorkItem* item = (WorkItem*)lParam; InterlockedExchange(&guiBusy, 0); SetBusy(FALSE);
        SetWindowTextA(controls[3], ""); SetWindowTextA(controls[4], ""); SetWindowTextA(controls[5], "");
        if (item->result == 0) { SetStatus(L"Operation completed successfully."); SetProgress(100); }
        else if (item->error == FL_ERROR_REPARSE_POINT) SetStatus(L"Lock aborted: the source folder contains a symbolic link, junction, or other reparse point. These entries are not supported.");
        else if (item->error == FL_ERROR_SECURE_DELETE_UNSUPPORTED) SetStatus(L"Delete-original refused: this copy-on-write volume (e.g. ReFS/Dev Drive) cannot honor a secure overwrite. Container kept, original untouched.");
        else if (item->error == FL_ERROR_UNLOCK_ACCESS_DENIED) SetStatus(L"Windows denied the final restore operation. Close any programs using the destination folder and try again. See folderlocker.log for details.");
        else if (item->error == FL_ERROR_FILESYSTEM) SetStatus(L"Operation failed: a source file could not be read (in use by another program, or access denied). Close it and retry; check folderlocker.log for the exact path.");
        else SetStatus(ErrorText(item->result));
        free(item); return 0;
    } else if (message == WM_CLOSE && InterlockedCompareExchange(&guiBusy, 0, 0) != 0) { MessageBoxW(window, L"Wait for the current operation to finish.", L"Operation in progress", MB_OK | MB_ICONINFORMATION); return 0; }
    else if (message == WM_DESTROY) { PostQuitMessage(0); return 0; }
    return DefWindowProcW(window, message, wParam, lParam);
}

static HFONT uiCreateFont(int height, int weight, BOOL italic)
{
    NONCLIENTMETRICSW metrics = {0}; metrics.cbSize = sizeof(metrics);
    SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, metrics.cbSize, &metrics, 0);
    LOGFONTW lf = metrics.lfMessageFont;
    lf.lfHeight = height; lf.lfWeight = weight; lf.lfItalic = (BYTE)italic;
    wcscpy_s(lf.lfFaceName, LF_FACESIZE, L"Segoe UI");
    return CreateFontIndirectW(&lf);
}

static HWND uiLabel(HWND parent, HINSTANCE inst, HFONT font, const wchar_t* text, int x, int y, int w, int h)
{ HWND c = CreateWindowW(L"STATIC", text, WS_CHILD | WS_VISIBLE | SS_LEFT, x, y, w, h, parent, NULL, inst, NULL); SendMessageW(c, WM_SETFONT, (WPARAM)font, TRUE); return c; }

static HWND uiEdit(HWND parent, HINSTANCE inst, HFONT font, int x, int y, int w, int h, int id, BOOL password)
{ DWORD ex = WS_EX_CLIENTEDGE; DWORD style = WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL | ES_LEFT; if (password) style |= ES_PASSWORD; HWND c = CreateWindowExW(ex, L"EDIT", L"", style, x, y, w, h, parent, (HMENU)(INT_PTR)id, inst, NULL); SendMessageW(c, WM_SETFONT, (WPARAM)font, TRUE); return c; }

static HWND uiButton(HWND parent, HINSTANCE inst, HFONT font, const wchar_t* text, int x, int y, int w, int h, int id, DWORD extra)
{ HWND c = CreateWindowW(L"BUTTON", text, WS_CHILD | WS_VISIBLE | extra, x, y, w, h, parent, (HMENU)(INT_PTR)id, inst, NULL); SendMessageW(c, WM_SETFONT, (WPARAM)font, TRUE); return c; }

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE previous, PWSTR commandLine, int show)
{
    (void)previous; (void)commandLine;
    INITCOMMONCONTROLSEX common = {sizeof(common), ICC_STANDARD_CLASSES | ICC_TAB_CLASSES | ICC_PROGRESS_CLASS}; InitCommonControlsEx(&common);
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
    WNDCLASSW klass = {0}; klass.hInstance = instance; klass.lpfnWndProc = WindowProc; klass.lpszClassName = L"FolderLockerGui"; klass.hCursor = LoadCursor(NULL, IDC_ARROW); klass.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1); RegisterClassW(&klass);
    wchar_t windowTitle[128]; swprintf_s(windowTitle, 128, L"FolderLocker v%S", FL_VERSION_STRING);

    gFontTitle = uiCreateFont(-24, FW_SEMIBOLD, FALSE);
    gFontHeading = uiCreateFont(-12, FW_SEMIBOLD, FALSE);
    gFontBody = uiCreateFont(-12, FW_NORMAL, FALSE);

    HWND window = CreateWindowExW(0, klass.lpszClassName, windowTitle, WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX, CW_USEDEFAULT, CW_USEDEFAULT, WINDOW_W, WINDOW_H, NULL, NULL, instance, NULL); if (!window) { Logger_Shutdown(); return 1; }

    HINSTANCE hi2 = instance;
    uiLabel(window, hi2, gFontTitle, L"FolderLocker", UI_TITLE_X, UI_TITLE_Y, 300, UI_TITLE_H);
    uiLabel(window, hi2, gFontBody, L"Secure Folder Protection", UI_TITLE_X, UI_SUB_Y, 300, UI_LABEL_H);

    tabCtrl = CreateWindowExW(0, WC_TABCONTROL, L"", WS_CHILD | WS_VISIBLE | TCS_FIXEDWIDTH, UI_TAB_X, UI_TAB_Y, UI_TAB_W, UI_TAB_H, window, (HMENU)(INT_PTR)IDC_TAB, instance, NULL);
    SendMessageW(tabCtrl, WM_SETFONT, (WPARAM)gFontBody, TRUE);
    TCITEMW tie = {0}; tie.mask = TCIF_TEXT;
    tie.pszText = L"LOCK"; TabCtrl_InsertItem(tabCtrl, 0, &tie);
    tie.pszText = L"UNLOCK"; TabCtrl_InsertItem(tabCtrl, 1, &tie);
    tie.pszText = L"CHANGE PASSWORD"; TabCtrl_InsertItem(tabCtrl, 2, &tie);

    const wchar_t* fieldLabels[] = {L"Source Folder", L"Container (.flkr)", L"Destination Folder", L"Current Password", L"New Password", L"Confirm Password"};
    controls[0] = uiEdit(window, hi2, gFontBody, UI_INPUT_X, UI_CONTENT_TOP, UI_INPUT_W, UI_FIELD_H, IDC_SOURCE, FALSE);
    labels[0] = uiLabel(window, hi2, gFontBody, fieldLabels[0], UI_LABEL_X, UI_CONTENT_TOP, UI_LABEL_W, UI_LABEL_H);
    controls[1] = uiEdit(window, hi2, gFontBody, UI_INPUT_X, UI_CONTENT_TOP, UI_INPUT_W, UI_FIELD_H, IDC_CONTAINER, FALSE);
    labels[1] = uiLabel(window, hi2, gFontBody, fieldLabels[1], UI_LABEL_X, UI_CONTENT_TOP, UI_LABEL_W, UI_LABEL_H);
    controls[2] = uiEdit(window, hi2, gFontBody, UI_INPUT_X, UI_CONTENT_TOP, UI_INPUT_W, UI_FIELD_H, IDC_DESTINATION, FALSE);
    labels[2] = uiLabel(window, hi2, gFontBody, fieldLabels[2], UI_LABEL_X, UI_CONTENT_TOP, UI_LABEL_W, UI_LABEL_H);
    controls[3] = uiEdit(window, hi2, gFontBody, UI_INPUT_X, UI_CONTENT_TOP, UI_INPUT_W, UI_FIELD_H, IDC_CURRENT, TRUE);
    labels[3] = uiLabel(window, hi2, gFontBody, fieldLabels[3], UI_LABEL_X, UI_CONTENT_TOP, UI_LABEL_W, UI_LABEL_H);
    controls[4] = uiEdit(window, hi2, gFontBody, UI_INPUT_X, UI_CONTENT_TOP, UI_INPUT_W, UI_FIELD_H, IDC_NEW, TRUE);
    labels[4] = uiLabel(window, hi2, gFontBody, fieldLabels[4], UI_LABEL_X, UI_CONTENT_TOP, UI_LABEL_W, UI_LABEL_H);
    controls[5] = uiEdit(window, hi2, gFontBody, UI_INPUT_X, UI_CONTENT_TOP, UI_INPUT_W, UI_FIELD_H, IDC_CONFIRM, TRUE);
    labels[5] = uiLabel(window, hi2, gFontBody, fieldLabels[5], UI_LABEL_X, UI_CONTENT_TOP, UI_LABEL_W, UI_LABEL_H);

    browseBtns[0] = uiButton(window, hi2, gFontBody, L"Browse", UI_BROWSE_X, UI_CONTENT_TOP, UI_BROWSE_W, UI_BTN_H, IDC_BROWSE_SOURCE, 0);
    browseBtns[1] = uiButton(window, hi2, gFontBody, L"Browse", UI_BROWSE_X, UI_CONTENT_TOP, UI_BROWSE_W, UI_BTN_H, IDC_BROWSE_CONTAINER, 0);
    browseBtns[2] = uiButton(window, hi2, gFontBody, L"Browse", UI_BROWSE_X, UI_CONTENT_TOP, UI_BROWSE_W, UI_BTN_H, IDC_BROWSE_DESTINATION, 0);

    deleteCheck = uiButton(window, hi2, gFontBody, L"Delete original after verification (overwrite is best effort)", UI_DELETE_X, UI_CONTENT_TOP, UI_DELETE_W, UI_LABEL_H + 10, IDC_DELETE, BS_AUTOCHECKBOX);

    lockBtn = uiButton(window, hi2, gFontBody, L"LOCK FOLDER", UI_PRIMARY_X, UI_CONTENT_TOP, UI_PRIMARY_W, UI_PRIMARY_H, IDC_LOCK, BS_DEFPUSHBUTTON);
    unlockBtn = uiButton(window, hi2, gFontBody, L"UNLOCK FOLDER", UI_PRIMARY_X, UI_CONTENT_TOP, UI_PRIMARY_W, UI_PRIMARY_H, IDC_UNLOCK, BS_DEFPUSHBUTTON);
    changeBtn = uiButton(window, hi2, gFontBody, L"CHANGE PASSWORD", UI_PRIMARY_X, UI_CONTENT_TOP, UI_PRIMARY_W, UI_PRIMARY_H, IDC_CHANGE, BS_DEFPUSHBUTTON);

    uiLabel(window, hi2, gFontHeading, L"Status", UI_STATUS_X, UI_STATUS_HEAD_Y, UI_STATUS_W, UI_LABEL_H);
    controls[6] = uiLabel(window, hi2, gFontBody, L"Ready.", UI_STATUS_X, UI_STATUS_TEXT_Y, UI_STATUS_W, UI_LABEL_H + 20);

    progressBar = CreateWindowExW(0, PROGRESS_CLASS, L"", WS_CHILD | WS_VISIBLE, UI_PROG_X, UI_PROG_Y, UI_PROG_W, UI_PROG_H, window, NULL, instance, NULL);
    SendMessageW(progressBar, WM_SETFONT, (WPARAM)gFontBody, TRUE);
    SendMessageW(progressBar, PBM_SETRANGE, 0, MAKELPARAM(0, 100));
    SendMessageW(progressBar, PBM_SETPOS, 0, 0);
    percentLabel = uiLabel(window, hi2, gFontBody, L"0%", UI_PERCENT_X, UI_PERCENT_Y, UI_PERCENT_W, UI_LABEL_H);

    LayoutMode(MODE_LOCK);
    ShowWindow(window, show); UpdateWindow(window); MSG message; while (GetMessageW(&message, NULL, 0, 0) > 0) { TranslateMessage(&message); DispatchMessageW(&message); }
    if (gFontTitle) DeleteObject(gFontTitle); if (gFontHeading) DeleteObject(gFontHeading); if (gFontBody) DeleteObject(gFontBody);
    Logger_Shutdown(); return (int)message.wParam;
}
