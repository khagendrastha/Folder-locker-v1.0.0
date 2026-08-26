#ifndef FOLDERLOCKER_CONTAINER_TYPES_H
#define FOLDERLOCKER_CONTAINER_TYPES_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include "../crypto/crypto_types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define FL_CONTAINER_MAGIC "FLKR"
#define FL_CONTAINER_VERSION 1u
#define FL_CONTAINER_HEADER_SIZE 132u
#define FL_CONTAINER_DEFAULT_CHUNK_SIZE (4u * 1024u * 1024u)

typedef enum ContainerStatus {
    CONTAINER_OK = 0,
    CONTAINER_ERR_INVALID_ARG,
    CONTAINER_ERR_FORMAT,
    CONTAINER_ERR_IO,
    CONTAINER_ERR_CRYPTO,
    CONTAINER_ERR_AUTH_FAILED,
    CONTAINER_ERR_OUT_OF_MEMORY,
    CONTAINER_ERR_LIMIT
} ContainerStatus;

typedef struct ContainerHeader {
    unsigned char magic[4];
    uint16_t version;
    uint16_t reserved;
    uint32_t flags;
    unsigned char salt[FL_PBKDF2_SALT_LEN];
    uint32_t iterations;
    unsigned char verifyTag[FL_AES256_KEY_LEN];
    unsigned char tocNonce[FL_GCM_NONCE_LEN];
    unsigned char tocTag[FL_GCM_TAG_LEN];
    uint64_t tocPlaintextLen;
    uint64_t tocOffset;
    uint64_t payloadOffset;
    uint32_t chunkSize;
    uint32_t chunkCount;
    uint64_t totalPlaintextSize;
} ContainerHeader;

#ifdef __cplusplus
}
#endif

#endif
