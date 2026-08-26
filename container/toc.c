#include "toc.h"
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include "../crypto/aes_gcm.h"
#include "../crypto/rng.h"
#include "../crypto/secure_mem.h"

#define TOC_INFO "FolderLocker-v1-toc"
#define TOC_MAX_ENTRIES 1000000u
#define TOC_MAX_PATH_CHARS 32767u

static void Put32(unsigned char* p, uint32_t v) { for (int i = 0; i < 4; i++) p[i] = (unsigned char)(v >> (8 * i)); }
static void Put64(unsigned char* p, uint64_t v) { for (int i = 0; i < 8; i++) p[i] = (unsigned char)(v >> (8 * i)); }
static uint32_t Get32(const unsigned char* p) { uint32_t v = 0; for (int i = 0; i < 4; i++) v |= (uint32_t)p[i] << (8 * i); return v; }
static uint64_t Get64(const unsigned char* p) { uint64_t v = 0; for (int i = 0; i < 8; i++) v |= (uint64_t)p[i] << (8 * i); return v; }

static bool IsSafeRelativePath(const wchar_t* path, bool isDirectory)
{
    if (path[0] == L'\0') return isDirectory;
    if (path[0] == L'\\' || path[0] == L'/' || (path[1] == L':')) return false;
    const wchar_t* part = path;
    while (*part != L'\0') {
        const wchar_t* end = part;
        while (*end != L'\0' && *end != L'\\' && *end != L'/') end++;
        size_t length = (size_t)(end - part);
        if (length == 0 || (length == 1 && part[0] == L'.') || (length == 2 && part[0] == L'.' && part[1] == L'.')) return false;
        part = (*end == L'\0') ? end : end + 1;
    }
    return true;
}

void TocBuilder_Init(TocBuilder* b) { if (b) memset(b, 0, sizeof(*b)); }

void TocBuilder_Free(TocBuilder* b)
{
    if (!b) return;
    for (size_t i = 0; i < b->count; i++) { free(b->entries[i].relativePath); b->entries[i].relativePath = NULL; }
    free(b->entries); memset(b, 0, sizeof(*b));
}

ContainerStatus TocBuilder_AddEntry(TocBuilder* b, const wchar_t* path, bool isDirectory, uint64_t size, uint64_t offset)
{
    if (!b || !path) return CONTAINER_ERR_INVALID_ARG;
    if (!IsSafeRelativePath(path, isDirectory)) return CONTAINER_ERR_FORMAT;
    size_t chars = wcslen(path);
    if (chars > TOC_MAX_PATH_CHARS || b->count >= TOC_MAX_ENTRIES) return CONTAINER_ERR_LIMIT;
    if (b->count == b->capacity) {
        size_t cap = b->capacity ? b->capacity * 2 : 16;
        TocEntry* p = (TocEntry*)realloc(b->entries, cap * sizeof(*p));
        if (!p) return CONTAINER_ERR_OUT_OF_MEMORY;
        b->entries = p; b->capacity = cap;
    }
    wchar_t* copy = (wchar_t*)malloc((chars + 1) * sizeof(wchar_t));
    if (!copy) return CONTAINER_ERR_OUT_OF_MEMORY;
    memcpy(copy, path, (chars + 1) * sizeof(wchar_t));
    b->entries[b->count++] = (TocEntry){ copy, isDirectory, size, offset };
    return CONTAINER_OK;
}

static ContainerStatus Toc_Size(const TocBuilder* b, size_t* out)
{
    if (!b || !out || b->count > UINT32_MAX) return CONTAINER_ERR_INVALID_ARG;
    size_t total = 4;
    for (size_t i = 0; i < b->count; i++) {
        size_t chars = wcslen(b->entries[i].relativePath);
        if (chars > UINT32_MAX || chars > TOC_MAX_PATH_CHARS || total > SIZE_MAX - 4 - chars * sizeof(wchar_t) - 20) return CONTAINER_ERR_LIMIT;
        total += 4 + chars * sizeof(wchar_t) + 20;
    }
    *out = total; return CONTAINER_OK;
}

ContainerStatus Toc_SerializeAndEncrypt(const TocBuilder* b, const unsigned char key[FL_AES256_KEY_LEN], unsigned char nonceOut[FL_GCM_NONCE_LEN], unsigned char** out, size_t* outLen, unsigned char tagOut[FL_GCM_TAG_LEN])
{
    if (!b || !key || !nonceOut || !out || !outLen || !tagOut) return CONTAINER_ERR_INVALID_ARG;
    *out = NULL; *outLen = 0;
    size_t len; ContainerStatus s = Toc_Size(b, &len); if (s != CONTAINER_OK) return s;
    unsigned char* plain = (unsigned char*)malloc(len); unsigned char* cipher = (unsigned char*)malloc(len);
    if (!plain || !cipher) { free(plain); free(cipher); return CONTAINER_ERR_OUT_OF_MEMORY; }
    size_t o = 0; Put32(plain + o, (uint32_t)b->count); o += 4;
    for (size_t i = 0; i < b->count; i++) {
        size_t chars = wcslen(b->entries[i].relativePath); Put32(plain + o, (uint32_t)chars); o += 4;
        memcpy(plain + o, b->entries[i].relativePath, chars * sizeof(wchar_t)); o += chars * sizeof(wchar_t);
        plain[o++] = b->entries[i].isDirectory ? 1 : 0; memset(plain + o, 0, 3); o += 3;
        Put64(plain + o, b->entries[i].fileSizeBytes); o += 8; Put64(plain + o, b->entries[i].payloadOffset); o += 8;
    }
    CryptoStatus cs = Crypto_RandomBytes(nonceOut, FL_GCM_NONCE_LEN);
    if (cs == CRYPTO_OK) cs = AesGcm_Encrypt(key, nonceOut, (const unsigned char*)TOC_INFO, sizeof(TOC_INFO) - 1, plain, len, cipher, tagOut);
    SecureMem_Zero(plain, len); free(plain);
    if (cs != CRYPTO_OK) { free(cipher); return cs == CRYPTO_ERR_AUTH_FAILED ? CONTAINER_ERR_AUTH_FAILED : CONTAINER_ERR_CRYPTO; }
    *out = cipher; *outLen = len; return CONTAINER_OK;
}

ContainerStatus Toc_DecryptAndParse(const unsigned char key[FL_AES256_KEY_LEN], const unsigned char nonce[FL_GCM_NONCE_LEN], const unsigned char* cipher, size_t len, const unsigned char tag[FL_GCM_TAG_LEN], TocBuilder* out)
{
    if (!key || !nonce || (!cipher && len) || !tag || !out || len < 4) return CONTAINER_ERR_INVALID_ARG;
    TocBuilder_Init(out); unsigned char* plain = (unsigned char*)malloc(len);
    if (!plain) return CONTAINER_ERR_OUT_OF_MEMORY;
    CryptoStatus cs = AesGcm_Decrypt(key, nonce, (const unsigned char*)TOC_INFO, sizeof(TOC_INFO) - 1, cipher, len, tag, plain);
    if (cs != CRYPTO_OK) { free(plain); return cs == CRYPTO_ERR_AUTH_FAILED ? CONTAINER_ERR_AUTH_FAILED : CONTAINER_ERR_CRYPTO; }
    size_t o = 0; uint32_t count = Get32(plain); o += 4;
    if (count > TOC_MAX_ENTRIES) { SecureMem_Zero(plain, len); free(plain); return CONTAINER_ERR_FORMAT; }
    for (uint32_t i = 0; i < count; i++) {
        if (o > len || len - o < 4) { TocBuilder_Free(out); SecureMem_Zero(plain, len); free(plain); return CONTAINER_ERR_FORMAT; }
        uint32_t chars = Get32(plain + o); o += 4;
        size_t pathBytes = (size_t)chars * sizeof(wchar_t);
        if (chars > TOC_MAX_PATH_CHARS || pathBytes > len - o || len - o - pathBytes < 20) { TocBuilder_Free(out); SecureMem_Zero(plain, len); free(plain); return CONTAINER_ERR_FORMAT; }
        wchar_t* path = (wchar_t*)malloc(pathBytes + sizeof(wchar_t));
        if (!path) { TocBuilder_Free(out); SecureMem_Zero(plain, len); free(plain); return CONTAINER_ERR_OUT_OF_MEMORY; }
        memcpy(path, plain + o, pathBytes); path[chars] = L'\0'; o += pathBytes;
        bool dir = plain[o] != 0; o += 4; uint64_t size = Get64(plain + o); o += 8; uint64_t offset = Get64(plain + o); o += 8;
        ContainerStatus s = TocBuilder_AddEntry(out, path, dir, size, offset); free(path);
        if (s != CONTAINER_OK) { TocBuilder_Free(out); SecureMem_Zero(plain, len); free(plain); return s; }
    }
    if (o != len) { TocBuilder_Free(out); SecureMem_Zero(plain, len); free(plain); return CONTAINER_ERR_FORMAT; }
    SecureMem_Zero(plain, len); free(plain); return CONTAINER_OK;
}
