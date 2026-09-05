#include "app_service.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <stdint.h>
#include <errno.h>
#include "cli_validation.h"
#include "../crypto/kdf.h"
#include "../crypto/rng.h"
#include "../crypto/secure_mem.h"
#include "../password/verify.h"
#include "../filesystem/path_utils.h"
#include "../filesystem/traverse.h"
#include "../filesystem/secure_delete.h"
#include "../container/pipeline.h"
#include "../logging/logger.h"

#define FL_HKDF_INFO_TOC "FolderLocker-v1-toc"
#define FL_HKDF_INFO_PAYLOAD "FolderLocker-v1-payload"

/*
 * Module 14 artifact namespaces (docs/Security.md). The staging name
 * must stay byte-compatible with MakeStagingDirectory below; the sweep
 * functions validate the FULL pattern (fixed prefix + exact hex count
 * + fixed suffix) so nothing user-created can ever match.
 */
#define FL_STAGING_PREFIX   L".fldlstage-"
#define FL_STAGING_HEX      16u
#define FL_PART_MIDDLE      L".part-"
#define FL_PART_HEX         8u
#define FL_PART_SUFFIX      L".tmp"
#define FL_NEW_SUFFIX       L".new"
/* A live operation never keeps an artifact for an hour; anything older
 * than this in our namespace is orphaned (e.g. by a hard crash). */
#define FL_STALE_ARTIFACT_SECONDS 3600ull

static void Report(const FolderLockerServiceOptions* o, FolderLockerStage stage, unsigned int percent)
{ if (o && o->progress) o->progress(stage, percent, o->progressContext); }

static void ReportError(const FolderLockerServiceOptions* o, FolderLockerError error)
{ if (o && o->error) o->error(error, o->errorContext); }

static bool DeriveKeys(const char* password, size_t length, const PasswordVerifier* verifier,
    unsigned char tocKey[FL_AES256_KEY_LEN], unsigned char payloadKey[FL_AES256_KEY_LEN])
{
    unsigned char master[FL_MASTER_KEY_LEN];
    CryptoStatus s = Kdf_DeriveMasterKey(password, length, verifier->salt, verifier->iterations, master);
    if (s == CRYPTO_OK) s = Kdf_DeriveSubkey(master, FL_HKDF_INFO_TOC, tocKey);
    if (s == CRYPTO_OK) s = Kdf_DeriveSubkey(master, FL_HKDF_INFO_PAYLOAD, payloadKey);
    SecureMem_Zero(master, sizeof(master));
    return s == CRYPTO_OK;
}

typedef struct LockContext { ContainerWriter* writer; ContainerStatus status; } LockContext;
static void LockVisitor(const FileSystemEntry* entry, void* context)
{
    LockContext* c = (LockContext*)context;
    if (c->status != CONTAINER_OK) return;
    if (entry->isDirectory) { c->status = ContainerWriter_AddDirectory(c->writer, entry->relativePath); return; }
    FILE* input = NULL;
    if (_wfopen_s(&input, entry->fullPath, L"rb") != 0 || !input) {
        LOG_ERROR("Lock: cannot read source file (in use or access denied), aborting: %ls (errno=%d)", entry->fullPath, errno);
        c->status = CONTAINER_ERR_IO;
        return;
    }
    c->status = ContainerWriter_AddFile(c->writer, entry->relativePath, input);
    fclose(input);
}

/*
 * Recursively deletes a tree whose files contain PLAINTEXT: every
 * regular file is first overwritten (single zero pass, write-through)
 * and only then unlinked -- the repository's documented best-effort
 * secure-deletion contract, never a physical-erasure guarantee
 * (docs/Security.md). Reparse points are NEVER followed: a link found
 * at any depth is removed as a link (its target may lie outside the
 * tree and must not be touched, let alone wiped). Any failure stops
 * the walk immediately; the caller treats false as fatal for the whole
 * destructive operation, so a half-wiped tree is always reported as an
 * error rather than silently "succeeding".
 */
static bool DeleteTreeSecure(const wchar_t* path)
{
    DWORD attrs = GetFileAttributesW(path);
    if (attrs == INVALID_FILE_ATTRIBUTES) return false;
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) {
        SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL);
        return (attrs & FILE_ATTRIBUTE_DIRECTORY) ? RemoveDirectoryW(path) != 0 : DeleteFileW(path) != 0;
    }
    if (!(attrs & FILE_ATTRIBUTE_DIRECTORY)) return FileSystem_SecureDeleteFile(path) == FS_OK;
    size_t length = wcslen(path);
    if (length > (SIZE_MAX / sizeof(wchar_t)) - 3) return false;
    wchar_t* pattern = (wchar_t*)malloc((length + 3) * sizeof(wchar_t));
    if (!pattern) return false;
    wcscpy_s(pattern, length + 3, path); wcscat_s(pattern, length + 3, L"\\*");
    WIN32_FIND_DATAW data; HANDLE find = FindFirstFileW(pattern, &data); free(pattern);
    if (find == INVALID_HANDLE_VALUE) return false;
    bool ok = true;
    do {
        if (wcscmp(data.cFileName, L".") == 0 || wcscmp(data.cFileName, L"..") == 0) continue;
        size_t childLength = length + 1 + wcslen(data.cFileName);
        wchar_t* child = (wchar_t*)malloc((childLength + 1) * sizeof(wchar_t));
        if (!child) { ok = false; break; }
        swprintf_s(child, childLength + 1, L"%ls\\%ls", path, data.cFileName);
        ok = DeleteTreeSecure(child); free(child);
        if (!ok) break;
    } while (FindNextFileW(find, &data) != 0);
    FindClose(find); if (!ok) return false;
    SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL); return RemoveDirectoryW(path) != 0;
}

/* ------------------------------------------------------------------ */
/* Module 14: stale-artifact sweeps (crash-orphaned staging trees and  */
/* interrupted password-change temporaries).                           */
/* ------------------------------------------------------------------ */

static bool IsHexChar(wchar_t c)
{
    return (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f') || (c >= L'A' && c <= L'F');
}

/* True when `name` is exactly <fixedPrefix><hexLen hex chars><fixedSuffix>. */
static bool NameMatchesPattern(const wchar_t* name, const wchar_t* fixedPrefix,
                               unsigned int hexLen, const wchar_t* fixedSuffix)
{
    size_t nameLen = wcslen(name), prefixLen = wcslen(fixedPrefix), suffixLen = wcslen(fixedSuffix);
    if (nameLen != prefixLen + hexLen + suffixLen) return false;
    if (wcsncmp(name, fixedPrefix, prefixLen) != 0) return false;
    if (suffixLen > 0 && wcsncmp(name + prefixLen + hexLen, fixedSuffix, suffixLen) != 0) return false;
    for (unsigned int i = 0; i < hexLen; i++) {
        if (!IsHexChar(name[prefixLen + i])) return false;
    }
    return true;
}

static bool PathIsAtLeastSecondsOld(const wchar_t* path, unsigned long long seconds)
{
    WIN32_FILE_ATTRIBUTE_DATA info;
    if (!GetFileAttributesExW(path, GetFileExInfoStandard, &info)) return false;
    ULARGE_INTEGER written = { info.ftLastWriteTime.dwLowDateTime, info.ftLastWriteTime.dwHighDateTime };
    FILETIME now;
    GetSystemTimeAsFileTime(&now);
    ULARGE_INTEGER nowValue = { now.dwLowDateTime, now.dwHighDateTime };
    if (nowValue.QuadPart <= written.QuadPart) return false;
    return (nowValue.QuadPart - written.QuadPart) >= seconds * 10000000ull;
}

static bool ParentOf(const wchar_t* path, wchar_t* parentOut, size_t parentChars)
{
    size_t length = wcslen(path);
    while (length > 1 && path[length - 1] == L'\\') length--;
    if (length == 0 || length >= parentChars) return false;
    if (wcsncpy_s(parentOut, parentChars, path, length) != 0) return false;
    parentOut[length] = L'\0';
    /* Keep the trailing separator of the parent itself ("C:\dir" form). */
    if (length >= 2 && parentOut[length - 2] == L':') {
        parentOut[length] = L'\\';
        parentOut[length + 1] = L'\0';
        return true;
    }
    wchar_t* slash = wcsrchr(parentOut, L'\\');
    if (!slash) return false;
    *(slash + 1) = L'\0';
    return parentOut[0] != L'\0';
}

static int SweepStagingDirsInParent(const wchar_t* parentDir)
{
    wchar_t pattern[FL_MAX_EXTENDED_PATH];
    if (_snwprintf_s(pattern, FL_MAX_EXTENDED_PATH, _TRUNCATE, L"%ls*", parentDir) < 0) return 0;
    WIN32_FIND_DATAW data;
    HANDLE find = FindFirstFileW(pattern, &data);
    if (find == INVALID_HANDLE_VALUE) return 0;
    int removed = 0;
    do {
        if (wcscmp(data.cFileName, L".") == 0 || wcscmp(data.cFileName, L"..") == 0) continue;
        if (!(data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        if (!NameMatchesPattern(data.cFileName, FL_STAGING_PREFIX, FL_STAGING_HEX, L"")) continue;
        wchar_t child[FL_MAX_EXTENDED_PATH];
        if (_snwprintf_s(child, FL_MAX_EXTENDED_PATH, _TRUNCATE, L"%ls%ls", parentDir, data.cFileName) < 0) continue;
        /* Age gate: a concurrent operation's live staging directory is
         * young by definition and therefore never matches. */
        if (!PathIsAtLeastSecondsOld(child, FL_STALE_ARTIFACT_SECONDS)) continue;
        /* Staging trees hold decrypted plaintext -> wiped tree delete. */
        if (DeleteTreeSecure(child)) {
            LOG_WARN("Removed stale FolderLocker staging directory '%ls'", child);
            removed++;
        } else {
            LOG_ERROR("Could not remove stale FolderLocker staging directory '%ls'", child);
        }
    } while (FindNextFileW(find, &data) != 0);
    FindClose(find);
    return removed;
}

int FolderLockerService_CleanupStaleStaging(const wchar_t* anchorPath)
{
    if (!anchorPath || anchorPath[0] == L'\0') return -1;
    wchar_t parent[FL_MAX_EXTENDED_PATH];
    if (!ParentOf(anchorPath, parent, FL_MAX_EXTENDED_PATH)) return -1;
    return SweepStagingDirsInParent(parent);
}

int FolderLockerService_CleanupStaleChangeTemps(const wchar_t* containerPath)
{
    if (!containerPath || containerPath[0] == L'\0') return -1;
    wchar_t parent[FL_MAX_EXTENDED_PATH], name[520];
    size_t length = wcslen(containerPath);
    while (length > 1 && containerPath[length - 1] == L'\\') length--;
    if (length == 0 || length >= 520) return -1;
    wchar_t trimmed[520];
    if (wcsncpy_s(trimmed, 520, containerPath, length) != 0) return -1;
    trimmed[length] = L'\0';
    wchar_t* slash = wcsrchr(trimmed, L'\\');
    if (!slash || slash == trimmed) return -1;
    *slash = L'\0';
    if (wcscpy_s(parent, FL_MAX_EXTENDED_PATH, trimmed) != 0) return -1;
    if (wcscat_s(parent, FL_MAX_EXTENDED_PATH, L"\\") != 0) return -1;
    if (wcscpy_s(name, 520, slash + 1) != 0 || name[0] == L'\0') return -1;

    wchar_t pattern[FL_MAX_EXTENDED_PATH];
    if (_snwprintf_s(pattern, FL_MAX_EXTENDED_PATH, _TRUNCATE, L"%ls*", parent) < 0) return 0;
    /* Part-temp shape: <containerName>.part-<8hex>.tmp -- the prefix is
     * runtime data, so assemble it once before enumerating. */
    wchar_t partPrefix[520];
    if (swprintf_s(partPrefix, 520, L"%ls%ls", name, FL_PART_MIDDLE) < 0) return 0;
    WIN32_FIND_DATAW data;
    HANDLE find = FindFirstFileW(pattern, &data);
    if (find == INVALID_HANDLE_VALUE) return 0;
    int removed = 0;
    do {
        if (wcscmp(data.cFileName, L".") == 0 || wcscmp(data.cFileName, L"..") == 0) continue;
        if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        if (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        bool isNew = NameMatchesPattern(data.cFileName, name, 0, FL_NEW_SUFFIX);
        bool isPart = NameMatchesPattern(data.cFileName, partPrefix, FL_PART_HEX, FL_PART_SUFFIX);
        if (!isNew && !isPart) continue;
        wchar_t child[FL_MAX_EXTENDED_PATH];
        if (_snwprintf_s(child, FL_MAX_EXTENDED_PATH, _TRUNCATE, L"%ls%ls", parent, data.cFileName) < 0) continue;
        if (!PathIsAtLeastSecondsOld(child, FL_STALE_ARTIFACT_SECONDS)) continue;
        bool deleted = false;
        if (isNew) {
            deleted = DeleteFileW(child) != 0;   /* ciphertext: plain unlink */
        } else {
            deleted = FileSystem_SecureDeleteFile(child) == FS_OK;  /* plaintext temp: wipe */
        }
        if (deleted) {
            LOG_WARN("Removed stale FolderLocker change-password artifact '%ls'", child);
            removed++;
        } else {
            LOG_ERROR("Could not remove stale FolderLocker change-password artifact '%ls'", child);
        }
    } while (FindNextFileW(find, &data) != 0);
    FindClose(find);
    return removed;
}

static int MakeHeader(const char* password, size_t length, const FolderLockerConfig* config,
    PasswordVerifier* verifier, unsigned char tocKey[FL_AES256_KEY_LEN], unsigned char payloadKey[FL_AES256_KEY_LEN])
{
    PasswordStatus ps = PasswordVerifier_CreateWithIterations(password, length, config->pbkdf2Iterations, verifier);
    if (ps != PASSWORD_OK || !DeriveKeys(password, length, verifier, tocKey, payloadKey)) return FL_EXIT_INTERNAL;
    return FL_EXIT_SUCCESS;
}

int FolderLockerService_Lock(const wchar_t* folderPath, const wchar_t* containerPath, bool deleteOriginal,
    char* password, size_t passwordLength, const FolderLockerServiceOptions* options)
{
    if (!password || passwordLength == 0 || !options || !options->config) return FL_EXIT_INVALID_ARGUMENTS;
    Report(options, FL_STAGE_VALIDATING, 0);
    int result = CliValidation_ValidateLockPaths(folderPath, containerPath);
    if (result != FL_EXIT_SUCCESS) { SecureMem_Zero(password, passwordLength); return result; }
    PasswordVerifier verifier; unsigned char tocKey[FL_AES256_KEY_LEN] = {0}, payloadKey[FL_AES256_KEY_LEN] = {0};
    Report(options, FL_STAGE_DERIVING_KEYS, 10);
    result = MakeHeader(password, strlen(password), options->config, &verifier, tocKey, payloadKey);
    if (result != FL_EXIT_SUCCESS) goto cleanup;
    ContainerHeader header = {0}; memcpy(header.magic, FL_CONTAINER_MAGIC, 4); header.version = FL_CONTAINER_VERSION;
    memcpy(header.salt, verifier.salt, sizeof(header.salt)); header.iterations = verifier.iterations;
    memcpy(header.verifyTag, verifier.verifyTag, sizeof(header.verifyTag)); header.chunkSize = options->config->chunkSize;
    ContainerWriter* writer = NULL; ContainerStatus cs = ContainerWriter_Open(containerPath, &header, tocKey, payloadKey, &writer);
    if (cs != CONTAINER_OK) { result = FL_EXIT_INTERNAL; goto cleanup; }
    LockContext context = {writer, CONTAINER_OK}; size_t skipped = 0; size_t reparsePoints = 0;
    Report(options, FL_STAGE_SCANNING, 20);
    FileSystemStatus fs = FileSystem_TraverseFolderEx(folderPath, LockVisitor, &context, &skipped, &reparsePoints);
    if (fs != FS_OK || context.status != CONTAINER_OK || skipped != 0) { if (reparsePoints != 0) ReportError(options, FL_ERROR_REPARSE_POINT); else ReportError(options, FL_ERROR_FILESYSTEM); ContainerWriter_Abort(writer); result = FL_EXIT_FILESYSTEM; goto cleanup; }
    Report(options, FL_STAGE_ENCRYPTING, 60); cs = ContainerWriter_Finalize(writer);
    if (cs != CONTAINER_OK) { result = FL_EXIT_INTERNAL; goto cleanup; }
    if (deleteOriginal) {
        ContainerReader* reader = NULL; Report(options, FL_STAGE_VERIFYING, 80);
        cs = ContainerReader_Open(containerPath, tocKey, payloadKey, &reader);
        if (cs == CONTAINER_OK) cs = ContainerReader_VerifyPayload(reader);
        ContainerReader_Close(reader);
        if (cs != CONTAINER_OK) { result = FL_EXIT_INTEGRITY; goto cleanup; }
        wchar_t extended[FL_MAX_EXTENDED_PATH];
        if (FileSystem_ToExtendedLengthPath(folderPath, extended, FL_MAX_EXTENDED_PATH) != FS_OK) { result = FL_EXIT_FILESYSTEM; goto cleanup; }
        /*
         * Secure-deletion contract (Module 14, docs/Security.md): refuse
         * to destroy the original on volumes whose copy-on-write design
         * makes overwrite-before-delete meaningless (ReFS / Dev Drive).
         * Fail closed: the verified container is kept AND the original
         * survives -- the user loses nothing and gets a clear error.
         */
        if (FileSystem_VolumeDefeatsOverwrite(extended)) {
            LOG_ERROR("Lock: --delete-original refused on a copy-on-write volume; the verified container was kept and the original left in place");
            ReportError(options, FL_ERROR_SECURE_DELETE_UNSUPPORTED);
            result = FL_EXIT_FILESYSTEM;
            goto cleanup;
        }
        if (!DeleteTreeSecure(extended)) { result = FL_EXIT_FILESYSTEM; goto cleanup; }
    }
    result = FL_EXIT_SUCCESS;
cleanup:
    SecureMem_Zero(password, passwordLength); SecureMem_Zero(tocKey, sizeof(tocKey)); SecureMem_Zero(payloadKey, sizeof(payloadKey));
    Report(options, result == FL_EXIT_SUCCESS ? FL_STAGE_COMPLETE : FL_STAGE_VALIDATING, result == FL_EXIT_SUCCESS ? 100 : 0);
    return result;
}

static bool JoinPath(const wchar_t* root, const wchar_t* relative, wchar_t* out, size_t outChars)
{ return relative[0] == L'\0' ? wcscpy_s(out, outChars, root) == 0 : swprintf_s(out, outChars, L"%ls\\%ls", root, relative) >= 0; }
static bool EnsureDirectoryTree(const wchar_t* path, size_t rootLength)
{
    wchar_t buffer[FL_MAX_EXTENDED_PATH]; size_t length = wcslen(path);
    if (length >= FL_MAX_EXTENDED_PATH || rootLength > length || wcscpy_s(buffer, FL_MAX_EXTENDED_PATH, path) != 0) return false;
    for (size_t i = rootLength; i <= length; i++) {
        if (buffer[i] != L'\\' && buffer[i] != L'/' && buffer[i] != L'\0') continue;
        wchar_t saved = buffer[i]; buffer[i] = L'\0';
        if (i > rootLength && !CreateDirectoryW(buffer, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) return false;
        if (i > rootLength) { DWORD a = GetFileAttributesW(buffer); if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY) || (a & FILE_ATTRIBUTE_REPARSE_POINT)) return false; }
        buffer[i] = saved;
    } return true;
}

/*
 * Creates a uniquely named staging directory as a SIBLING of the requested
 * destination (same parent => same volume => the final MoveFileExW is a
 * true rename, not a copy). The name carries 64 bits of CSPRNG output so
 * it can neither be predicted nor collide in practice; on the astronomically
 * unlikely ERROR_ALREADY_EXISTS the draw is simply repeated. The directory
 * is created but nothing is extracted yet.
 */
static bool MakeStagingDirectory(const wchar_t* extendedDestinationRoot, wchar_t* outStaging, size_t outChars)
{
    wchar_t parent[FL_MAX_EXTENDED_PATH];
    if (wcscpy_s(parent, FL_MAX_EXTENDED_PATH, extendedDestinationRoot) != 0) return false;
    size_t length = wcslen(parent);
    while (length > 0 && parent[length - 1] == L'\\') parent[--length] = L'\0';
    wchar_t* slash = wcsrchr(parent, L'\\');
    /* Extended-length form is \\?\C:\... : keep everything up to and
     * including the separator before the destination's own name. */
    if (!slash || (size_t)(slash - parent) + 1 < 7) return false;
    parent[(size_t)(slash - parent) + 1] = L'\0';

    unsigned char draw[8];
    for (int attempt = 0; attempt < 8; attempt++) {
        if (Crypto_RandomBytes(draw, sizeof(draw)) != CRYPTO_OK) return false;
        if (swprintf_s(outStaging, outChars,
                L"%ls.fldlstage-%02x%02x%02x%02x%02x%02x%02x%02x",
                parent, draw[0], draw[1], draw[2], draw[3],
                draw[4], draw[5], draw[6], draw[7]) < 0) return false;
        if (CreateDirectoryW(outStaging, NULL)) return true;
        if (GetLastError() != ERROR_ALREADY_EXISTS) return false;
    }
    return false;
}

int FolderLockerService_Unlock(const wchar_t* containerPath, const wchar_t* destinationPath, char* password,
    size_t passwordLength, const FolderLockerServiceOptions* options)
{
    if (!password || passwordLength == 0 || !options) return FL_EXIT_INVALID_ARGUMENTS;
    Report(options, FL_STAGE_VALIDATING, 0); int result = CliValidation_ValidateUnlockPaths(containerPath, destinationPath); if (result != 0) { SecureMem_Zero(password, passwordLength); return result; }
    /* Module 14 housekeeping before anything is created: remove
     * crash-orphaned staging trees next to the destination and stale
     * password-change temporaries next to the container. Both sweeps
     * are pattern-, type-, reparse- and age-gated (one hour), so a
     * concurrent operation's live artifacts can never match; removal
     * failures are logged and never fail this operation. */
    FolderLockerService_CleanupStaleStaging(destinationPath);
    FolderLockerService_CleanupStaleChangeTemps(containerPath);
    FILE* file = NULL; ContainerHeader header = {0}; ContainerStatus cs = CONTAINER_ERR_IO;
    if (_wfopen_s(&file, containerPath, L"rb") == 0 && file) { cs = ContainerFormat_ReadHeader(file, &header); fclose(file); }
    if (cs != CONTAINER_OK) { SecureMem_Zero(password, passwordLength); return FL_EXIT_FILESYSTEM; }
    PasswordVerifier verifier; memcpy(verifier.salt, header.salt, sizeof(verifier.salt)); verifier.iterations = header.iterations; memcpy(verifier.verifyTag, header.verifyTag, sizeof(verifier.verifyTag));
    if (PasswordVerifier_Check(&verifier, password, strlen(password)) != PASSWORD_OK) { SecureMem_Zero(password, passwordLength); return FL_EXIT_AUTHENTICATION; }
    unsigned char tocKey[FL_AES256_KEY_LEN] = {0}, payloadKey[FL_AES256_KEY_LEN] = {0}; Report(options, FL_STAGE_DERIVING_KEYS, 15);
    if (!DeriveKeys(password, strlen(password), &verifier, tocKey, payloadKey)) { result = FL_EXIT_INTERNAL; goto unlock_cleanup; }
    ContainerReader* reader = NULL; Report(options, FL_STAGE_VERIFYING, 30); cs = ContainerReader_Open(containerPath, tocKey, payloadKey, &reader);
    if (cs != CONTAINER_OK) { result = cs == CONTAINER_ERR_AUTH_FAILED ? FL_EXIT_AUTHENTICATION : FL_EXIT_INTEGRITY; goto unlock_cleanup; }
    /*
     * Transactional restore (F1): everything is extracted into a uniquely
     * named staging directory created as a sibling of the requested
     * destination. Only after EVERY entry has been decrypted and
     * authenticated does the staging tree get renamed onto the final
     * destination (same volume => atomic rename). Any earlier failure
     * deletes the staging tree; the destination path is never touched,
     * so a corrupted container can no longer leave partial or zero-byte
     * files behind as if they were a successful result.
     */
    wchar_t root[FL_MAX_EXTENDED_PATH], staging[FL_MAX_EXTENDED_PATH];
    if (FileSystem_ToExtendedLengthPath(destinationPath, root, FL_MAX_EXTENDED_PATH) != FS_OK ||
        !MakeStagingDirectory(root, staging, FL_MAX_EXTENDED_PATH)) { result = FL_EXIT_FILESYSTEM; goto reader_cleanup; }
    size_t rootLength = wcslen(staging); Report(options, FL_STAGE_RESTORING, 55);
    for (size_t i = 0; i < ContainerReader_GetEntryCount(reader); i++) {
        const TocEntry* entry = ContainerReader_GetEntry(reader, i); wchar_t target[FL_MAX_EXTENDED_PATH];
        if (!JoinPath(staging, entry->relativePath, target, FL_MAX_EXTENDED_PATH)) { cs = CONTAINER_ERR_LIMIT; break; }
        if (entry->isDirectory) { if (!EnsureDirectoryTree(target, rootLength)) { cs = CONTAINER_ERR_IO; break; } }
        else { wchar_t parent[FL_MAX_EXTENDED_PATH]; wcscpy_s(parent, FL_MAX_EXTENDED_PATH, target); wchar_t* slash = wcsrchr(parent, L'\\'); if (slash) { *slash = L'\0'; if (!EnsureDirectoryTree(parent, rootLength)) { cs = CONTAINER_ERR_IO; break; } } FILE* out = NULL; if (_wfopen_s(&out, target, L"wb") != 0 || !out) { cs = CONTAINER_ERR_IO; break; } cs = ContainerReader_ExtractEntry(reader, i, out); fclose(out); if (cs != CONTAINER_OK) break; }
    }
    if (cs == CONTAINER_OK) {
        /* MOVEFILE_WRITE_THROUGH without REPLACE_EXISTING: the rename
         * fails rather than overwriting if something materialized at the
         * destination since validation, preserving destination-exists
         * protection against races. */
        if (MoveFileExW(staging, root, MOVEFILE_WRITE_THROUGH)) {
            result = FL_EXIT_SUCCESS;
            Report(options, FL_STAGE_COMPLETE, 100);
        } else {
            LOG_ERROR("Unlock: the verified tree could not be moved into the destination (GetLastError=%lu)", GetLastError());
            if (GetLastError() == ERROR_ACCESS_DENIED) ReportError(options, FL_ERROR_UNLOCK_ACCESS_DENIED);
            DeleteTreeSecure(staging);
            result = FL_EXIT_FILESYSTEM;
        }
    } else {
        DeleteTreeSecure(staging);
        result = FL_EXIT_INTEGRITY;
    }
reader_cleanup: ContainerReader_Close(reader);
unlock_cleanup: SecureMem_Zero(password, passwordLength); SecureMem_Zero(tocKey, sizeof(tocKey)); SecureMem_Zero(payloadKey, sizeof(payloadKey)); return result;
}

/*
 * Copies one decrypted entry through a plaintext temporary file, per the
 * Module 14 contract (docs/Security.md):
 *   - the temp is created EXCLUSIVELY ("x" mode) under a CSPRNG name
     * next to the container itself, so a local attacker cannot pre-create
 *   or predict it;
 *   - it is wiped via FileSystem_SecureDeleteFile on EVERY exit path,
 *     success or failure, minimizing the plaintext window;
 *   - if anything ever leaks one anyway (hard crash), the age-gated
 *     stale-temp sweep removes it on a later run.
 */
static ContainerStatus CopyEntryThroughWipedTemp(ContainerWriter* writer, ContainerReader* reader,
    size_t index, const wchar_t* relativePath, const wchar_t* containerPath)
{
    wchar_t tempPath[FL_MAX_EXTENDED_PATH];
    size_t baseLength = wcslen(containerPath);
    if (baseLength == 0 || baseLength > FL_MAX_EXTENDED_PATH - 24) return CONTAINER_ERR_LIMIT;
    for (int attempt = 0; attempt < 8; attempt++) {
        unsigned char draw[4];
        if (Crypto_RandomBytes(draw, sizeof(draw)) != CRYPTO_OK) {
            LOG_ERROR("ChangePassword: CSPRNG draw for the plaintext temp failed"); return CONTAINER_ERR_IO;
        }
        if (swprintf_s(tempPath, FL_MAX_EXTENDED_PATH, L"%ls.part-%02x%02x%02x%02x.tmp",
                containerPath, draw[0], draw[1], draw[2], draw[3]) < 0) return CONTAINER_ERR_LIMIT;
        FILE* staged = NULL;
        /* "wb+x": like tmpfile_s's "wb+", but exclusively created under a
         * name an attacker cannot pre-create or predict. */
        errno_t err = _wfopen_s(&staged, tempPath, L"wb+x");
        if (err != 0 || !staged) {
            if (err == EEXIST) continue; /* astronomically unlikely collision: redraw */
            LOG_ERROR("ChangePassword: could not create plaintext temp '%ls' (errno=%d)", tempPath, (int)err);
            return CONTAINER_ERR_IO;
        }
        ContainerStatus status = ContainerReader_ExtractEntry(reader, index, staged);
        if (status == CONTAINER_OK) {
            rewind(staged);
            status = ContainerWriter_AddFile(writer, relativePath, staged);
            if (status != CONTAINER_OK) {
                LOG_ERROR("ChangePassword: restaging '%ls' failed at ContainerWriter_AddFile (status %d)", relativePath, (int)status);
            }
        } else {
            LOG_ERROR("ChangePassword: extracting '%ls' failed at ContainerReader_ExtractEntry (status %d)", relativePath, (int)status);
        }
        fclose(staged);
        /* Wipe regardless of how the copy went. A rare failure here is
         * logged and later caught by the stale-temp sweep. */
        if (FileSystem_SecureDeleteFile(tempPath) != FS_OK) {
            LOG_ERROR("ChangePassword: could not securely remove plaintext temp '%ls'", tempPath);
        }
        return status;
    }
    return CONTAINER_ERR_IO;
}

int FolderLockerService_ChangePassword(const wchar_t* containerPath, char* oldPassword, size_t oldPasswordLength,
    char* newPassword, size_t newPasswordLength, const FolderLockerServiceOptions* options)
{
    if (!containerPath || !oldPassword || !newPassword || !options || !options->config) return FL_EXIT_INVALID_ARGUMENTS;
    if (GetFileAttributesW(containerPath) == INVALID_FILE_ATTRIBUTES) { SecureMem_Zero(oldPassword, oldPasswordLength); SecureMem_Zero(newPassword, newPasswordLength); return FL_EXIT_SOURCE_NOT_FOUND; }
    /* Module 14 housekeeping: clear this container's stale .new/.part
     * leftovers (and any orphaned staging trees nearby) before starting.
     * Pattern- and age-gated; failures logged, never fatal here. */
    FolderLockerService_CleanupStaleStaging(containerPath);
    FolderLockerService_CleanupStaleChangeTemps(containerPath);
    FILE* file = NULL; ContainerHeader oldHeader = {0}; ContainerStatus cs = CONTAINER_ERR_IO;
    if (_wfopen_s(&file, containerPath, L"rb") == 0 && file) { cs = ContainerFormat_ReadHeader(file, &oldHeader); fclose(file); }
    if (cs != CONTAINER_OK) { SecureMem_Zero(oldPassword, oldPasswordLength); SecureMem_Zero(newPassword, newPasswordLength); return FL_EXIT_FILESYSTEM; }
    PasswordVerifier oldVerifier; memcpy(oldVerifier.salt, oldHeader.salt, sizeof(oldVerifier.salt)); oldVerifier.iterations = oldHeader.iterations; memcpy(oldVerifier.verifyTag, oldHeader.verifyTag, sizeof(oldVerifier.verifyTag));
    if (PasswordVerifier_Check(&oldVerifier, oldPassword, strlen(oldPassword)) != PASSWORD_OK) { SecureMem_Zero(oldPassword, oldPasswordLength); return FL_EXIT_AUTHENTICATION; }
    /* The rebuilt container is written to a staging path and swapped in only
     * after the reader is closed: the original container cannot be replaced
     * while this process still holds it open (sharing violation), and a
     * failed swap must leave the original untouched. */
    wchar_t* stagingPath = NULL; size_t containerLen = wcslen(containerPath); int failureCode = FL_EXIT_INTERNAL;
    if (containerLen > (SIZE_MAX / sizeof(wchar_t)) - 5) { cs = CONTAINER_ERR_LIMIT; goto change_cleanup; }
    stagingPath = (wchar_t*)malloc((containerLen + 5) * sizeof(wchar_t));
    if (!stagingPath) { cs = CONTAINER_ERR_OUT_OF_MEMORY; goto change_cleanup; }
    if (wcscpy_s(stagingPath, containerLen + 5, containerPath) != 0 || wcscat_s(stagingPath, containerLen + 5, L".new") != 0) { cs = CONTAINER_ERR_LIMIT; goto change_cleanup; }
    DeleteFileW(stagingPath);
    unsigned char oldToc[FL_AES256_KEY_LEN] = {0}, oldPayload[FL_AES256_KEY_LEN] = {0}, newToc[FL_AES256_KEY_LEN] = {0}, newPayload[FL_AES256_KEY_LEN] = {0};
    if (!DeriveKeys(oldPassword, strlen(oldPassword), &oldVerifier, oldToc, oldPayload)) { LOG_ERROR("ChangePassword: deriving the current password's keys failed"); cs = CONTAINER_ERR_AUTH_FAILED; goto change_cleanup; }
    ContainerReader* reader = NULL; Report(options, FL_STAGE_VERIFYING, 20); cs = ContainerReader_Open(containerPath, oldToc, oldPayload, &reader); if (cs == CONTAINER_OK) cs = ContainerReader_VerifyPayload(reader);
    if (cs != CONTAINER_OK) { LOG_ERROR("ChangePassword: opening or verifying the original container failed (status %d)", (int)cs); ContainerReader_Close(reader); goto change_cleanup; }
    PasswordVerifier newVerifier; PasswordStatus newPasswordStatus = PasswordVerifier_CreateWithIterations(newPassword, strlen(newPassword), options->config->pbkdf2Iterations, &newVerifier);
    if (newPasswordStatus == PASSWORD_OK && !DeriveKeys(newPassword, strlen(newPassword), &newVerifier, newToc, newPayload)) newPasswordStatus = PASSWORD_ERR_CRYPTO;
    if (newPasswordStatus != PASSWORD_OK) { LOG_ERROR("ChangePassword: the new password was rejected (status %d)", (int)newPasswordStatus); cs = CONTAINER_ERR_INVALID_ARG; failureCode = FL_EXIT_WEAK_PASSWORD; goto reader_change_cleanup; }
    ContainerHeader newHeader = oldHeader; memcpy(newHeader.salt, newVerifier.salt, sizeof(newHeader.salt)); newHeader.iterations = newVerifier.iterations; memcpy(newHeader.verifyTag, newVerifier.verifyTag, sizeof(newHeader.verifyTag));
    ContainerWriter* writer = NULL; Report(options, FL_STAGE_CHANGING_PASSWORD, 50); cs = ContainerWriter_Open(stagingPath, &newHeader, newToc, newPayload, &writer);
    if (cs == CONTAINER_OK) for (size_t i = 0; i < ContainerReader_GetEntryCount(reader); i++) { const TocEntry* e = ContainerReader_GetEntry(reader, i); if (e->isDirectory) cs = ContainerWriter_AddDirectory(writer, e->relativePath); else cs = CopyEntryThroughWipedTemp(writer, reader, i, e->relativePath, containerPath); if (cs != CONTAINER_OK) break; }
    if (cs == CONTAINER_OK) cs = ContainerWriter_Finalize(writer); else ContainerWriter_Abort(writer);
    if (cs == CONTAINER_OK) {
        ContainerReader* stagedReader = NULL; Report(options, FL_STAGE_VERIFYING, 70);
        ContainerStatus verified = ContainerReader_Open(stagingPath, newToc, newPayload, &stagedReader);
        if (verified == CONTAINER_OK) verified = ContainerReader_VerifyPayload(stagedReader);
        if (stagedReader) ContainerReader_Close(stagedReader);
        if (verified != CONTAINER_OK) { LOG_ERROR("ChangePassword: the rebuilt container failed verification (status %d)", (int)verified); DeleteFileW(stagingPath); cs = verified; }
    }
    if (cs == CONTAINER_OK) {
        ContainerReader_Close(reader); reader = NULL;
        if (!MoveFileExW(stagingPath, containerPath, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            LOG_ERROR("ChangePassword: final swap onto the container failed (GetLastError=%lu)", GetLastError());
            DeleteFileW(stagingPath); cs = CONTAINER_ERR_IO;
        }
    } else LOG_ERROR("ChangePassword: container rebuild failed (status %d)", (int)cs);
reader_change_cleanup: if (reader) ContainerReader_Close(reader);
change_cleanup: free(stagingPath); SecureMem_Zero(oldPassword, oldPasswordLength); SecureMem_Zero(newPassword, newPasswordLength); SecureMem_Zero(oldToc, sizeof(oldToc)); SecureMem_Zero(oldPayload, sizeof(oldPayload)); SecureMem_Zero(newToc, sizeof(newToc)); SecureMem_Zero(newPayload, sizeof(newPayload));
    if (cs == CONTAINER_OK) { Report(options, FL_STAGE_COMPLETE, 100); return FL_EXIT_SUCCESS; }
    /* F2: preserve the documented exit-code contract (src/exit_codes.h,
     * docs/README.md) instead of collapsing every late failure into a
     * generic internal error. Weak-password policy rejections carry their
     * own code; tamper/integrity failures of the ORIGINAL or REBUILT
     * container map to INTEGRITY; I/O problems to FILESYSTEM. */
    if (failureCode == FL_EXIT_WEAK_PASSWORD) return FL_EXIT_WEAK_PASSWORD;
    switch (cs) {
        case CONTAINER_ERR_AUTH_FAILED: return FL_EXIT_INTEGRITY;
        case CONTAINER_ERR_IO: return FL_EXIT_FILESYSTEM;
        default: return FL_EXIT_INTERNAL;
    }
}
