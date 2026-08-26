#ifndef FOLDERLOCKER_CONTAINER_TOC_H
#define FOLDERLOCKER_CONTAINER_TOC_H

#include <stdbool.h>
#include <stdint.h>
#include <wchar.h>
#include "container_types.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct TocEntry {
    wchar_t* relativePath;
    bool isDirectory;
    uint64_t fileSizeBytes;
    uint64_t payloadOffset;
} TocEntry;

typedef struct TocBuilder {
    TocEntry* entries;
    size_t count;
    size_t capacity;
} TocBuilder;

void TocBuilder_Init(TocBuilder* builder);
void TocBuilder_Free(TocBuilder* builder);
ContainerStatus TocBuilder_AddEntry(TocBuilder* builder, const wchar_t* relativePath, bool isDirectory, uint64_t fileSizeBytes, uint64_t payloadOffset);
ContainerStatus Toc_SerializeAndEncrypt(const TocBuilder* builder, const unsigned char key[FL_AES256_KEY_LEN], unsigned char nonceOut[FL_GCM_NONCE_LEN], unsigned char** ciphertextOut, size_t* ciphertextLenOut, unsigned char tagOut[FL_GCM_TAG_LEN]);
ContainerStatus Toc_DecryptAndParse(const unsigned char key[FL_AES256_KEY_LEN], const unsigned char nonce[FL_GCM_NONCE_LEN], const unsigned char* ciphertext, size_t ciphertextLen, const unsigned char tag[FL_GCM_TAG_LEN], TocBuilder* builderOut);

#ifdef __cplusplus
}
#endif

#endif
