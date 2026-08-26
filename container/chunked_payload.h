#ifndef FOLDERLOCKER_CONTAINER_CHUNKED_PAYLOAD_H
#define FOLDERLOCKER_CONTAINER_CHUNKED_PAYLOAD_H

#include <stddef.h>
#include <stdint.h>
#include "container_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* A record is nonce || ciphertext || authentication tag. */
ContainerStatus ChunkedPayload_Encrypt(const unsigned char key[FL_AES256_KEY_LEN], uint64_t chunkIndex, uint64_t totalChunks, const unsigned char* plaintext, size_t plaintextLen, unsigned char** recordOut, size_t* recordLenOut);
ContainerStatus ChunkedPayload_Decrypt(const unsigned char key[FL_AES256_KEY_LEN], uint64_t chunkIndex, uint64_t totalChunks, const unsigned char* record, size_t recordLen, unsigned char* plaintextOut, size_t plaintextLen);

#ifdef __cplusplus
}
#endif

#endif
