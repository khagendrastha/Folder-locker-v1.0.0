#include "pipeline.h"
#include <windows.h>
#include <io.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "chunked_payload.h"
#include "../crypto/secure_mem.h"

struct ContainerWriter {
    FILE* output;
    FILE* staging;
    wchar_t* tempPath;
    wchar_t* outputPath;
    ContainerHeader header;
    unsigned char tocKey[FL_AES256_KEY_LEN];
    unsigned char payloadKey[FL_AES256_KEY_LEN];
    TocBuilder toc;
    uint64_t totalPlaintextSize;
};

struct ContainerReader {
    FILE* stream;
    ContainerHeader header;
    unsigned char tocKey[FL_AES256_KEY_LEN];
    unsigned char payloadKey[FL_AES256_KEY_LEN];
    TocBuilder toc;
};

static void WriterFree(ContainerWriter* writer, bool deleteTemp)
{
    if (!writer) return;
    if (writer->output) fclose(writer->output);
    if (writer->staging) fclose(writer->staging);
    if (deleteTemp && writer->tempPath) DeleteFileW(writer->tempPath);
    free(writer->tempPath);
    free(writer->outputPath);
    SecureMem_Zero(writer->tocKey, sizeof(writer->tocKey));
    SecureMem_Zero(writer->payloadKey, sizeof(writer->payloadKey));
    TocBuilder_Free(&writer->toc);
    free(writer);
}

ContainerStatus ContainerWriter_Open(const wchar_t* outputPath, const ContainerHeader* templateHeader, const unsigned char tocKey[FL_AES256_KEY_LEN], const unsigned char payloadKey[FL_AES256_KEY_LEN], ContainerWriter** out)
{
    if (!outputPath || !templateHeader || !tocKey || !payloadKey || !out || outputPath[0] == L'\0') return CONTAINER_ERR_INVALID_ARG;
    *out = NULL;
    size_t pathLen = wcslen(outputPath);
    if (pathLen > (SIZE_MAX / sizeof(wchar_t)) - 5) return CONTAINER_ERR_LIMIT;
    ContainerWriter* writer = (ContainerWriter*)calloc(1, sizeof(*writer));
    if (!writer) return CONTAINER_ERR_OUT_OF_MEMORY;
    writer->tempPath = (wchar_t*)malloc((pathLen + 5) * sizeof(wchar_t));
    writer->outputPath = (wchar_t*)malloc((pathLen + 1) * sizeof(wchar_t));
    if (!writer->tempPath || !writer->outputPath) { WriterFree(writer, false); return CONTAINER_ERR_OUT_OF_MEMORY; }
    wcscpy_s(writer->tempPath, pathLen + 5, outputPath);
    wcscat_s(writer->tempPath, pathLen + 5, L".tmp");
    wcscpy_s(writer->outputPath, pathLen + 1, outputPath);
    errno_t err = _wfopen_s(&writer->output, writer->tempPath, L"w+b");
    if (err != 0 || !writer->output) { WriterFree(writer, true); return CONTAINER_ERR_IO; }
    if (tmpfile_s(&writer->staging) != 0 || !writer->staging) { WriterFree(writer, true); return CONTAINER_ERR_IO; }
    writer->header = *templateHeader;
    memcpy(writer->tocKey, tocKey, sizeof(writer->tocKey));
    memcpy(writer->payloadKey, payloadKey, sizeof(writer->payloadKey));
    writer->header.tocOffset = FL_CONTAINER_HEADER_SIZE;
    writer->header.tocPlaintextLen = 0;
    writer->header.payloadOffset = FL_CONTAINER_HEADER_SIZE;
    writer->header.chunkCount = 0;
    writer->header.totalPlaintextSize = 0;
    if (writer->header.chunkSize == 0) writer->header.chunkSize = FL_CONTAINER_DEFAULT_CHUNK_SIZE;
    TocBuilder_Init(&writer->toc);
    *out = writer;
    return CONTAINER_OK;
}

ContainerStatus ContainerWriter_AddDirectory(ContainerWriter* writer, const wchar_t* path)
{
    if (!writer || !path) return CONTAINER_ERR_INVALID_ARG;
    return TocBuilder_AddEntry(&writer->toc, path, true, 0, writer->totalPlaintextSize);
}

ContainerStatus ContainerWriter_AddFile(ContainerWriter* writer, const wchar_t* path, FILE* input)
{
    if (!writer || !path || !input) return CONTAINER_ERR_INVALID_ARG;
    uint64_t offset = writer->totalPlaintextSize;
    unsigned char buffer[64 * 1024];
    uint64_t size = 0;
    for (;;) {
        size_t got = fread(buffer, 1, sizeof(buffer), input);
        if (got != 0 && fwrite(buffer, 1, got, writer->staging) != got) return CONTAINER_ERR_IO;
        if (UINT64_MAX - size < got || UINT64_MAX - writer->totalPlaintextSize < got) return CONTAINER_ERR_LIMIT;
        size += got; writer->totalPlaintextSize += got;
        if (got < sizeof(buffer)) {
            if (ferror(input)) return CONTAINER_ERR_IO;
            break;
        }
    }
    ContainerStatus s = TocBuilder_AddEntry(&writer->toc, path, false, size, offset);
    if (s != CONTAINER_OK) writer->totalPlaintextSize -= size;
    return s;
}

static ContainerStatus WriteAll(FILE* stream, const unsigned char* data, size_t len)
{
    return fwrite(data, 1, len, stream) == len ? CONTAINER_OK : CONTAINER_ERR_IO;
}

ContainerStatus ContainerWriter_Finalize(ContainerWriter* writer)
{
    if (!writer) return CONTAINER_ERR_INVALID_ARG;
    if (writer->totalPlaintextSize > UINT64_MAX - writer->header.tocOffset) { WriterFree(writer, true); return CONTAINER_ERR_LIMIT; }
    unsigned char* tocCipher = NULL; size_t tocLen = 0;
    ContainerStatus s = Toc_SerializeAndEncrypt(&writer->toc, writer->tocKey, writer->header.tocNonce, &tocCipher, &tocLen, writer->header.tocTag);
    if (s != CONTAINER_OK) { WriterFree(writer, true); return s; }
    writer->header.tocPlaintextLen = tocLen;
    writer->header.payloadOffset = writer->header.tocOffset + tocLen;
    if (writer->totalPlaintextSize > UINT64_MAX - (writer->header.chunkSize - 1)) { WriterFree(writer, true); return CONTAINER_ERR_LIMIT; }
    uint64_t chunks = writer->totalPlaintextSize == 0 ? 0 : (writer->totalPlaintextSize + writer->header.chunkSize - 1) / writer->header.chunkSize;
    if (chunks > UINT32_MAX) { SecureMem_Zero(tocCipher, tocLen); free(tocCipher); WriterFree(writer, true); return CONTAINER_ERR_LIMIT; }
    writer->header.chunkCount = (uint32_t)chunks;
    writer->header.totalPlaintextSize = writer->totalPlaintextSize;
    s = ContainerFormat_ValidateHeader(&writer->header);
    if (s == CONTAINER_OK && (_fseeki64(writer->output, writer->header.tocOffset, SEEK_SET) != 0 || WriteAll(writer->output, tocCipher, tocLen) != CONTAINER_OK)) s = CONTAINER_ERR_IO;
    SecureMem_Zero(tocCipher, tocLen); free(tocCipher);
    if (s != CONTAINER_OK) { WriterFree(writer, true); return s; }
    rewind(writer->staging);
    unsigned char* plain = (unsigned char*)malloc(writer->header.chunkSize);
    if (!plain) { WriterFree(writer, true); return CONTAINER_ERR_OUT_OF_MEMORY; }
    for (uint64_t i = 0; i < chunks; i++) {
        size_t expected = (size_t)((writer->totalPlaintextSize - i * writer->header.chunkSize) > writer->header.chunkSize ? writer->header.chunkSize : (writer->totalPlaintextSize - i * writer->header.chunkSize));
        if (fread(plain, 1, expected, writer->staging) != expected) { s = CONTAINER_ERR_IO; break; }
        unsigned char* record = NULL; size_t recordLen = 0;
        s = ChunkedPayload_Encrypt(writer->payloadKey, i, chunks, plain, expected, &record, &recordLen);
        SecureMem_Zero(plain, expected);
        if (s != CONTAINER_OK) break;
        if (WriteAll(writer->output, record, recordLen) != CONTAINER_OK) s = CONTAINER_ERR_IO;
        free(record);
        if (s != CONTAINER_OK) break;
    }
    free(plain);
    if (s == CONTAINER_OK && (_fseeki64(writer->output, 0, SEEK_SET) != 0 || ContainerFormat_WriteHeader(writer->output, &writer->header) != CONTAINER_OK || fflush(writer->output) != 0)) s = CONTAINER_ERR_IO;
    if (s != CONTAINER_OK) { WriterFree(writer, true); return s; }
    fclose(writer->output); writer->output = NULL;
    if (!MoveFileExW(writer->tempPath, writer->outputPath, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) { WriterFree(writer, true); return CONTAINER_ERR_IO; }
    WriterFree(writer, false);
    return CONTAINER_OK;
}

void ContainerWriter_Abort(ContainerWriter* writer) { WriterFree(writer, true); }

static ContainerStatus ReadAll(FILE* stream, unsigned char* data, size_t len)
{
    return fread(data, 1, len, stream) == len ? CONTAINER_OK : CONTAINER_ERR_IO;
}

ContainerStatus ContainerReader_Open(const wchar_t* path, const unsigned char tocKey[FL_AES256_KEY_LEN], const unsigned char payloadKey[FL_AES256_KEY_LEN], ContainerReader** out)
{
    if (!path || !tocKey || !payloadKey || !out) return CONTAINER_ERR_INVALID_ARG;
    *out = NULL; ContainerReader* reader = (ContainerReader*)calloc(1, sizeof(*reader));
    if (!reader) return CONTAINER_ERR_OUT_OF_MEMORY;
    errno_t err = _wfopen_s(&reader->stream, path, L"rb");
    if (err != 0 || !reader->stream) { free(reader); return CONTAINER_ERR_IO; }
    memcpy(reader->tocKey, tocKey, sizeof(reader->tocKey)); memcpy(reader->payloadKey, payloadKey, sizeof(reader->payloadKey));
    ContainerStatus s = ContainerFormat_ReadHeader(reader->stream, &reader->header);
    if (s == CONTAINER_OK && reader->header.tocPlaintextLen > SIZE_MAX) s = CONTAINER_ERR_LIMIT;
    unsigned char* cipher = NULL;
    if (s == CONTAINER_OK) {
        cipher = (unsigned char*)malloc((size_t)reader->header.tocPlaintextLen);
        if (!cipher) s = CONTAINER_ERR_OUT_OF_MEMORY;
    }
    if (s == CONTAINER_OK && (_fseeki64(reader->stream, reader->header.tocOffset, SEEK_SET) != 0 || ReadAll(reader->stream, cipher, (size_t)reader->header.tocPlaintextLen) != CONTAINER_OK)) s = CONTAINER_ERR_IO;
    TocBuilder_Init(&reader->toc);
    if (s == CONTAINER_OK) s = Toc_DecryptAndParse(reader->tocKey, reader->header.tocNonce, cipher, (size_t)reader->header.tocPlaintextLen, reader->header.tocTag, &reader->toc);
    free(cipher);
    if (s == CONTAINER_OK) {
        if (reader->header.totalPlaintextSize > UINT64_MAX - (reader->header.chunkSize - 1)) s = CONTAINER_ERR_FORMAT;
        if (s == CONTAINER_OK) {
            uint64_t expected = reader->header.totalPlaintextSize == 0 ? 0 : (reader->header.totalPlaintextSize + reader->header.chunkSize - 1) / reader->header.chunkSize;
            if (expected != reader->header.chunkCount) s = CONTAINER_ERR_FORMAT;
        }
    }
    if (s != CONTAINER_OK) { ContainerReader_Close(reader); return s; }
    *out = reader; return CONTAINER_OK;
}

void ContainerReader_Close(ContainerReader* reader)
{
    if (!reader) return;
    if (reader->stream) fclose(reader->stream);
    SecureMem_Zero(reader->tocKey, sizeof(reader->tocKey)); SecureMem_Zero(reader->payloadKey, sizeof(reader->payloadKey));
    TocBuilder_Free(&reader->toc); free(reader);
}

const ContainerHeader* ContainerReader_GetHeader(const ContainerReader* reader) { return reader ? &reader->header : NULL; }
size_t ContainerReader_GetEntryCount(const ContainerReader* reader) { return reader ? reader->toc.count : 0; }
const TocEntry* ContainerReader_GetEntry(const ContainerReader* reader, size_t index) { return reader && index < reader->toc.count ? &reader->toc.entries[index] : NULL; }

ContainerStatus ContainerReader_ExtractEntry(ContainerReader* reader, size_t index, FILE* output)
{
    if (!reader || !output || index >= reader->toc.count) return CONTAINER_ERR_INVALID_ARG;
    const TocEntry* entry = &reader->toc.entries[index];
    if (entry->isDirectory || entry->fileSizeBytes > reader->header.totalPlaintextSize || entry->payloadOffset > reader->header.totalPlaintextSize - entry->fileSizeBytes) return CONTAINER_ERR_FORMAT;
    if (entry->fileSizeBytes == 0) return CONTAINER_OK;
    if (_fseeki64(reader->stream, reader->header.payloadOffset, SEEK_SET) != 0) return CONTAINER_ERR_IO;
    unsigned char* plain = (unsigned char*)malloc(reader->header.chunkSize); if (!plain) return CONTAINER_ERR_OUT_OF_MEMORY;
    uint64_t logical = 0;
    for (uint64_t i = 0; i < reader->header.chunkCount; i++) {
        uint64_t remaining = reader->header.totalPlaintextSize - logical;
        size_t plainLen = (size_t)(remaining > reader->header.chunkSize ? reader->header.chunkSize : remaining);
        size_t recordLen = FL_GCM_NONCE_LEN + plainLen + FL_GCM_TAG_LEN;
        unsigned char* record = (unsigned char*)malloc(recordLen);
        if (!record || ReadAll(reader->stream, record, recordLen) != CONTAINER_OK) { free(record); free(plain); return CONTAINER_ERR_IO; }
        uint64_t end = logical + plainLen; uint64_t wantedEnd = entry->payloadOffset + entry->fileSizeBytes;
        if (end > entry->payloadOffset && logical < wantedEnd) {
            ContainerStatus s = ChunkedPayload_Decrypt(reader->payloadKey, i, reader->header.chunkCount, record, recordLen, plain, plainLen);
            free(record); if (s != CONTAINER_OK) { free(plain); return s; }
            uint64_t from = entry->payloadOffset > logical ? entry->payloadOffset - logical : 0;
            uint64_t to = wantedEnd < end ? wantedEnd - logical : plainLen;
            if (fwrite(plain + from, 1, (size_t)(to - from), output) != (size_t)(to - from)) { free(plain); return CONTAINER_ERR_IO; }
        } else free(record);
        logical = end;
    }
    free(plain); return CONTAINER_OK;
}

ContainerStatus ContainerReader_VerifyPayload(ContainerReader* reader)
{
    if (!reader) return CONTAINER_ERR_INVALID_ARG;
    if (_fseeki64(reader->stream, reader->header.payloadOffset, SEEK_SET) != 0) return CONTAINER_ERR_IO;
    unsigned char* plain = (unsigned char*)malloc(reader->header.chunkSize);
    if (!plain) return CONTAINER_ERR_OUT_OF_MEMORY;
    for (uint64_t i = 0; i < reader->header.chunkCount; i++) {
        uint64_t remaining = reader->header.totalPlaintextSize - i * reader->header.chunkSize;
        size_t plainLen = (size_t)(remaining > reader->header.chunkSize ? reader->header.chunkSize : remaining);
        size_t recordLen = FL_GCM_NONCE_LEN + plainLen + FL_GCM_TAG_LEN;
        unsigned char* record = (unsigned char*)malloc(recordLen);
        if (!record || ReadAll(reader->stream, record, recordLen) != CONTAINER_OK) { free(record); free(plain); return CONTAINER_ERR_IO; }
        ContainerStatus s = ChunkedPayload_Decrypt(reader->payloadKey, i, reader->header.chunkCount, record, recordLen, plain, plainLen);
        free(record);
        if (s != CONTAINER_OK) { free(plain); return s; }
    }
    SecureMem_Zero(plain, reader->header.chunkSize);
    free(plain);
    return CONTAINER_OK;
}
