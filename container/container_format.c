#include "container_format.h"
#include <string.h>
#include "../crypto/crypto_types.h"

static void Put16(unsigned char* p, uint16_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); }
static void Put32(unsigned char* p, uint32_t v) { for (int i = 0; i < 4; i++) p[i] = (unsigned char)(v >> (8 * i)); }
static void Put64(unsigned char* p, uint64_t v) { for (int i = 0; i < 8; i++) p[i] = (unsigned char)(v >> (8 * i)); }
static uint16_t Get16(const unsigned char* p) { return (uint16_t)p[0] | ((uint16_t)p[1] << 8); }
static uint32_t Get32(const unsigned char* p) { uint32_t v = 0; for (int i = 0; i < 4; i++) v |= (uint32_t)p[i] << (8 * i); return v; }
static uint64_t Get64(const unsigned char* p) { uint64_t v = 0; for (int i = 0; i < 8; i++) v |= (uint64_t)p[i] << (8 * i); return v; }

static void Serialize(const ContainerHeader* h, unsigned char out[FL_CONTAINER_HEADER_SIZE])
{
    size_t o = 0;
    memcpy(out + o, h->magic, 4); o += 4;
    Put16(out + o, h->version); o += 2; Put16(out + o, h->reserved); o += 2;
    Put32(out + o, h->flags); o += 4; memcpy(out + o, h->salt, 16); o += 16;
    Put32(out + o, h->iterations); o += 4; memcpy(out + o, h->verifyTag, 32); o += 32;
    memcpy(out + o, h->tocNonce, 12); o += 12; memcpy(out + o, h->tocTag, 16); o += 16;
    Put64(out + o, h->tocPlaintextLen); o += 8; Put64(out + o, h->tocOffset); o += 8;
    Put64(out + o, h->payloadOffset); o += 8; Put32(out + o, h->chunkSize); o += 4;
    Put32(out + o, h->chunkCount); o += 4; Put64(out + o, h->totalPlaintextSize);
}

static void Deserialize(const unsigned char in[FL_CONTAINER_HEADER_SIZE], ContainerHeader* h)
{
    size_t o = 0;
    memcpy(h->magic, in + o, 4); o += 4; h->version = Get16(in + o); o += 2; h->reserved = Get16(in + o); o += 2;
    h->flags = Get32(in + o); o += 4; memcpy(h->salt, in + o, 16); o += 16;
    h->iterations = Get32(in + o); o += 4; memcpy(h->verifyTag, in + o, 32); o += 32;
    memcpy(h->tocNonce, in + o, 12); o += 12; memcpy(h->tocTag, in + o, 16); o += 16;
    h->tocPlaintextLen = Get64(in + o); o += 8; h->tocOffset = Get64(in + o); o += 8;
    h->payloadOffset = Get64(in + o); o += 8; h->chunkSize = Get32(in + o); o += 4;
    h->chunkCount = Get32(in + o); o += 4; h->totalPlaintextSize = Get64(in + o);
}

ContainerStatus ContainerFormat_ValidateHeader(const ContainerHeader* h)
{
    if (!h) return CONTAINER_ERR_INVALID_ARG;
    if (memcmp(h->magic, FL_CONTAINER_MAGIC, 4) != 0 || h->version != FL_CONTAINER_VERSION || h->reserved != 0) return CONTAINER_ERR_FORMAT;
    if (h->iterations < FL_PBKDF2_MIN_ITERATIONS || h->iterations > FL_PBKDF2_MAX_ITERATIONS || h->chunkSize == 0 || h->tocOffset < FL_CONTAINER_HEADER_SIZE || h->payloadOffset < h->tocOffset) return CONTAINER_ERR_FORMAT;
    if (h->tocPlaintextLen > UINT64_MAX - h->tocOffset || h->payloadOffset < h->tocOffset + h->tocPlaintextLen) return CONTAINER_ERR_FORMAT;
    if (h->tocPlaintextLen > (uint64_t)SIZE_MAX) return CONTAINER_ERR_LIMIT;
    return CONTAINER_OK;
}

ContainerStatus ContainerFormat_WriteHeader(FILE* stream, const ContainerHeader* h)
{
    if (!stream || !h) return CONTAINER_ERR_INVALID_ARG;
    ContainerStatus s = ContainerFormat_ValidateHeader(h); if (s != CONTAINER_OK) return s;
    unsigned char bytes[FL_CONTAINER_HEADER_SIZE]; Serialize(h, bytes);
    return fwrite(bytes, 1, sizeof(bytes), stream) == sizeof(bytes) ? CONTAINER_OK : CONTAINER_ERR_IO;
}

ContainerStatus ContainerFormat_ReadHeader(FILE* stream, ContainerHeader* h)
{
    if (!stream || !h) return CONTAINER_ERR_INVALID_ARG;
    unsigned char bytes[FL_CONTAINER_HEADER_SIZE];
    if (fread(bytes, 1, sizeof(bytes), stream) != sizeof(bytes)) return CONTAINER_ERR_IO;
    Deserialize(bytes, h);
    return ContainerFormat_ValidateHeader(h);
}
