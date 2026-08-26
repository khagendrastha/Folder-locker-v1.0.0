#include <windows.h>
#include <stdio.h>
#include <string.h>
#include "../container/pipeline.h"
#include "../container/container_format.h"
#include "../config/config.h"
#include "test_support.h"
#include "test_fs_helpers.h"
#include "test_runner.h"

static int g_testsRun = 0;
static int g_testsPassed = 0;

/* Reads a container header straight from disk (test-local helper kept
 * next to its only caller below). */
static bool ReadContainerHeaderFromDiskHelper(const wchar_t* path, ContainerHeader* header)
{
    FILE* file = NULL;
    if (_wfopen_s(&file, path, L"rb") != 0 || !file) return false;
    ContainerStatus status = ContainerFormat_ReadHeader(file, header);
    fclose(file);
    return status == CONTAINER_OK;
}

static void FillPatternHelper(unsigned char* buffer, size_t length)
{
    unsigned int state = 0x12345678u;
    for (size_t i = 0; i < length; i++) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        buffer[i] = (unsigned char)(state & 0xFFu);
    }
}

/* Module 12: whole-FILE container corruption matrix. The chunk-record
 * level tamper test lives in test_container.c; these tests tamper with
 * real published container files on disk, at layer boundaries no
 * single record covers: TOC region, payload region, truncation from
 * both ends, junk input, and header metadata that lies about the
 * payload layout. Every case must fail CLEANLY and be caught by the
 * reader's own checks. Runs against a copy; the pristine container is
 * re-verified afterwards to prove detection never mutates input. */
static void Test_ContainerFileCorruptionMatrix(const wchar_t* pristinePath,
    const unsigned char tocKey[FL_AES256_KEY_LEN], const unsigned char payloadKey[FL_AES256_KEY_LEN])
{
    printf("ContainerFile_CorruptionMatrix:\n");
    wchar_t tempDir[MAX_PATH];
    DWORD length = GetTempPathW(MAX_PATH, tempDir);
    if (length == 0 || length >= MAX_PATH) {
        TEST_CHECK(false, "temporary directory available for corruption tests");
        return;
    }
    wchar_t payloadTampered[MAX_PATH], tocTampered[MAX_PATH], truncatedTail[MAX_PATH];
    wchar_t truncatedHeader[MAX_PATH], metadataLie[MAX_PATH], junkFile[MAX_PATH];
    swprintf_s(payloadTampered, MAX_PATH, L"%lsFolderLockerPipelineTamperPayload.flkr", tempDir);
    swprintf_s(tocTampered, MAX_PATH, L"%lsFolderLockerPipelineTamperToc.flkr", tempDir);
    swprintf_s(truncatedTail, MAX_PATH, L"%lsFolderLockerPipelineTruncTail.flkr", tempDir);
    swprintf_s(truncatedHeader, MAX_PATH, L"%lsFolderLockerPipelineTruncHeader.flkr", tempDir);
    swprintf_s(metadataLie, MAX_PATH, L"%lsFolderLockerPipelineMetaLie.flkr", tempDir);
    swprintf_s(junkFile, MAX_PATH, L"%lsFolderLockerPipelineJunk.flkr", tempDir);
    DeleteFileW(payloadTampered); DeleteFileW(tocTampered); DeleteFileW(truncatedTail);
    DeleteFileW(truncatedHeader); DeleteFileW(metadataLie); DeleteFileW(junkFile);

    ContainerHeader pristineHeader;
    bool haveHeader = ReadContainerHeaderFromDiskHelper(pristinePath, &pristineHeader);
    TEST_CHECK(haveHeader, "pristine container header parses for tamper targeting");
    if (!haveHeader) return;

    /* Case 1: flip one payload ciphertext byte -> TOC still opens, the
     * payload itself fails authentication. */
    if (!TestSupport_CopyFileSimple(pristinePath, payloadTampered) ||
        !TestSupport_FlipByte(payloadTampered, pristineHeader.payloadOffset + FL_GCM_NONCE_LEN + 1)) {
        TEST_CHECK(false, "payload-tamper copy prepared");
        return;
    }
    {
        ContainerReader* reader = NULL;
        TEST_CHECK(ContainerReader_Open(payloadTampered, tocKey, payloadKey, &reader) == CONTAINER_OK,
                   "a corrupted payload does not prevent the TOC from authenticating");
        TEST_CHECK(reader != NULL && ContainerReader_VerifyPayload(reader) == CONTAINER_ERR_AUTH_FAILED,
                   "a single flipped payload byte is rejected by whole-payload verification");
        ContainerReader_Close(reader);
    }

    /* Case 2: flip one encrypted-TOC byte -> Open must refuse. */
    if (!TestSupport_CopyFileSimple(pristinePath, tocTampered) ||
        !TestSupport_FlipByte(tocTampered, pristineHeader.tocOffset + pristineHeader.tocPlaintextLen - 1)) {
        TEST_CHECK(false, "TOC-tamper copy prepared");
        return;
    }
    {
        ContainerReader* reader = NULL;
        TEST_CHECK(ContainerReader_Open(tocTampered, tocKey, payloadKey, &reader) == CONTAINER_ERR_AUTH_FAILED,
                   "a corrupted TOC fails authentication at open time");
        ContainerReader_Close(reader);
    }

    /* Case 3: lose exactly the final byte -> structure intact but a
     * chunk record can no longer be fully read. */
    unsigned char* pristineBytes = NULL; size_t pristineLen = 0;
    bool sized = TestSupport_ReadWholeFile(pristinePath, &pristineBytes, &pristineLen);
    TEST_CHECK(sized && pristineLen > FL_CONTAINER_HEADER_SIZE, "pristine container size measured");
    if (!sized || pristineLen <= FL_CONTAINER_HEADER_SIZE) { free(pristineBytes); return; }
    free(pristineBytes);

    if (!TestSupport_CopyFileSimple(pristinePath, truncatedTail) ||
        !TestSupport_TruncateFile(truncatedTail, pristineLen - 1)) {
        TEST_CHECK(false, "tail-truncated copy prepared");
        return;
    }
    {
        ContainerReader* reader = NULL;
        ContainerStatus openStatus = ContainerReader_Open(truncatedTail, tocKey, payloadKey, &reader);
        TEST_CHECK(openStatus == CONTAINER_OK,
                   "losing the last byte still leaves header and TOC readable");
        TEST_CHECK(ContainerReader_VerifyPayload(reader) == CONTAINER_ERR_IO,
                   "a tail-truncated container fails payload verification with a clean IO error");
        ContainerReader_Close(reader);
    }

    /* Case 4: cut into the fixed header itself -> nothing may parse. */
    if (!TestSupport_CopyFileSimple(pristinePath, truncatedHeader) ||
        !TestSupport_TruncateFile(truncatedHeader, FL_CONTAINER_HEADER_SIZE - 10)) {
        TEST_CHECK(false, "header-truncated copy prepared");
        return;
    }
    {
        ContainerReader* reader = NULL;
        TEST_CHECK(ContainerReader_Open(truncatedHeader, tocKey, payloadKey, &reader) == CONTAINER_ERR_IO,
                   "a container shorter than its fixed header is rejected as IO failure");
        ContainerReader_Close(reader);
    }

    /* Case 5: a non-container file wearing the .flkr extension. */
    {
        unsigned char junk[4096];
        FillPatternHelper(junk, sizeof(junk));
        TEST_CHECK(TestSupport_WriteFileBytes(junkFile, junk, sizeof(junk)),
                   "junk .flkr file written");
        ContainerReader* reader = NULL;
        TEST_CHECK(ContainerReader_Open(junkFile, tocKey, payloadKey, &reader) == CONTAINER_ERR_FORMAT,
                   "a junk file with a container extension is rejected as a format error");
        ContainerReader_Close(reader);
    }

    /* Case 6: header metadata inconsistent with the payload layout --
     * totalPlaintextSize raised so it no longer matches chunkCount. */
    if (!TestSupport_CopyFileSimple(pristinePath, metadataLie)) {
        TEST_CHECK(false, "metadata-lie copy prepared");
        return;
    }
    {
        ContainerHeader h = pristineHeader;
        h.totalPlaintextSize += h.chunkSize; /* validator passes; consistency check must catch it */
        FILE* rw = NULL;
        bool rewritten = false;
        if (_wfopen_s(&rw, metadataLie, L"r+b") == 0 && rw) {
            rewritten = _fseeki64(rw, 0, SEEK_SET) == 0 &&
                        ContainerFormat_WriteHeader(rw, &h) == CONTAINER_OK;
            fclose(rw);
        }
        TEST_CHECK(rewritten, "lying header rewritten onto the copy");
        ContainerReader* reader = NULL;
        TEST_CHECK(ContainerReader_Open(metadataLie, tocKey, payloadKey, &reader) == CONTAINER_ERR_FORMAT,
                   "a totalPlaintextSize/chunkCount inconsistency is rejected at open time");
        ContainerReader_Close(reader);
    }

    /* The untouched original survives every experiment above. */
    {
        ContainerReader* reader = NULL;
        bool pristineStillValid =
            ContainerReader_Open(pristinePath, tocKey, payloadKey, &reader) == CONTAINER_OK &&
            ContainerReader_VerifyPayload(reader) == CONTAINER_OK;
        ContainerReader_Close(reader);
        TEST_CHECK(pristineStillValid, "the pristine container remains fully valid after all tamper tests");
    }

    DeleteFileW(payloadTampered); DeleteFileW(tocTampered); DeleteFileW(truncatedTail);
    DeleteFileW(truncatedHeader); DeleteFileW(metadataLie); DeleteFileW(junkFile);
}

/* Module 12: an aborted writer must leave neither the target output
 * nor its staging file behind -- this is what makes a failed lock
 * non-misleading on disk. */
static void Test_WriterAbortLeavesNoStaging(void)
{
    printf("ContainerWriter_AbortCleanup:\n");
    wchar_t tempDir[MAX_PATH];
    DWORD length = GetTempPathW(MAX_PATH, tempDir);
    if (length == 0 || length >= MAX_PATH) {
        TEST_CHECK(false, "temporary directory available for abort tests");
        return;
    }
    wchar_t outputPath[MAX_PATH], tempPath[MAX_PATH];
    swprintf_s(outputPath, MAX_PATH, L"%lsFolderLockerPipelineAbort.flkr", tempDir);
    swprintf_s(tempPath, MAX_PATH, L"%lsFolderLockerPipelineAbort.flkr.tmp", tempDir);
    DeleteFileW(outputPath); DeleteFileW(tempPath);

    ContainerHeader header;
    memset(&header, 0, sizeof(header));
    memcpy(header.magic, FL_CONTAINER_MAGIC, 4);
    header.version = FL_CONTAINER_VERSION;
    header.iterations = 600000;
    header.chunkSize = 4096;

    unsigned char tocKey[FL_AES256_KEY_LEN] = { 1 };
    unsigned char payloadKey[FL_AES256_KEY_LEN] = { 2 };
    ContainerWriter* writer = NULL;
    TEST_CHECK(ContainerWriter_Open(outputPath, &header, tocKey, payloadKey, &writer) == CONTAINER_OK,
               "writer opens for the abort scenario");
    if (!writer) return;
    (void)ContainerWriter_AddDirectory(writer, L"doomed"); /* content is irrelevant to the abort */
    ContainerWriter_Abort(writer);

    TEST_CHECK(!TestSupport_FileExists(outputPath), "an aborted writer publishes no output container");
    TEST_CHECK(!TestSupport_FileExists(tempPath), "an aborted writer deletes its .tmp staging file");

    DeleteFileW(outputPath); DeleteFileW(tempPath);
}

void RunPipelineTests(int* outRun, int* outPassed)
{
    printf("--- Container pipeline tests ---\n");
    g_testsRun = 0; g_testsPassed = 0;
    wchar_t tempDir[MAX_PATH], containerPath[MAX_PATH];
    DWORD length = GetTempPathW(MAX_PATH, tempDir);
    TEST_CHECK(length > 0 && length < MAX_PATH, "Windows temporary directory is available");
    if (length == 0 || length >= MAX_PATH) { *outRun = g_testsRun; *outPassed = g_testsPassed; return; }
    swprintf_s(containerPath, MAX_PATH, L"%lsFolderLockerPipelineTest.flkr", tempDir);
    DeleteFileW(containerPath);

    ContainerHeader header;
    memset(&header, 0, sizeof(header));
    memcpy(header.magic, FL_CONTAINER_MAGIC, 4);
    header.version = FL_CONTAINER_VERSION;
    header.iterations = 600000;
    FolderLockerConfig config;
    Config_SetDefaults(&config);
    config.chunkSize = 4096;
    header.chunkSize = config.chunkSize;
    unsigned char tocKey[FL_AES256_KEY_LEN] = { 1 };
    unsigned char payloadKey[FL_AES256_KEY_LEN] = { 2 };
    ContainerWriter* writer = NULL;
    ContainerStatus s = ContainerWriter_Open(containerPath, &header, tocKey, payloadKey, &writer);
    TEST_CHECK(s == CONTAINER_OK, "writer opens a temporary container");
    if (s != CONTAINER_OK) { *outRun = g_testsRun; *outPassed = g_testsPassed; return; }
    TEST_CHECK(ContainerWriter_AddDirectory(writer, L"empty") == CONTAINER_OK, "writer records an empty directory");
    FILE* input = NULL;
    tmpfile_s(&input);
    unsigned char contents[8192];
    for (size_t i = 0; i < sizeof(contents); i++) contents[i] = (unsigned char)('A' + (i % 26));
    if (input) fwrite(contents, 1, sizeof(contents), input);
    if (input) rewind(input);
    TEST_CHECK(input != NULL && ContainerWriter_AddFile(writer, L"data.txt", input) == CONTAINER_OK, "writer stages a file");
    if (input) fclose(input);
    FILE* zeroInput = NULL;
    tmpfile_s(&zeroInput);
    TEST_CHECK(zeroInput != NULL && ContainerWriter_AddFile(writer, L"zero.bin", zeroInput) == CONTAINER_OK,
               "writer stages a zero-byte file");
    if (zeroInput) fclose(zeroInput);
    TEST_CHECK(ContainerWriter_Finalize(writer) == CONTAINER_OK, "writer finalizes and atomically publishes the container");

    ContainerReader* reader = NULL;
    s = ContainerReader_Open(containerPath, tocKey, payloadKey, &reader);
    TEST_CHECK(s == CONTAINER_OK, "reader opens and authenticates the container TOC");
    TEST_CHECK(reader != NULL && ContainerReader_GetEntryCount(reader) == 3, "reader sees all three TOC entries");
    TEST_CHECK(reader != NULL && ContainerReader_VerifyPayload(reader) == CONTAINER_OK, "reader authenticates every payload chunk");
    TEST_CHECK(reader != NULL && ContainerReader_GetHeader(reader)->chunkSize == config.chunkSize, "new container stores the configured chunk size");
    config.chunkSize = 16;
    TEST_CHECK(reader != NULL && ContainerReader_GetHeader(reader)->chunkSize != config.chunkSize, "existing container keeps its stored chunk size after configuration changes");
    FILE* output = NULL;
    tmpfile_s(&output);
    unsigned char recovered[sizeof(contents)] = { 0 };
    if (reader && output) s = ContainerReader_ExtractEntry(reader, 1, output); else s = CONTAINER_ERR_IO;
    if (output) { rewind(output); fread(recovered, 1, sizeof(contents), output); }
    TEST_CHECK(s == CONTAINER_OK && memcmp(recovered, contents, sizeof(contents)) == 0, "reader extracts the original file across multiple chunks");
    if (output) fclose(output);

    /* Zero-byte extraction: succeeds immediately and produces nothing. */
    {
        FILE* zeroOutput = NULL;
        tmpfile_s(&zeroOutput);
        ContainerStatus zeroStatus = (reader && zeroOutput)
            ? ContainerReader_ExtractEntry(reader, 2, zeroOutput) : CONTAINER_ERR_IO;
        int extraByte = EOF;
        if (zeroStatus == CONTAINER_OK && zeroOutput) {
            rewind(zeroOutput);
            extraByte = fgetc(zeroOutput);
        }
        TEST_CHECK(zeroStatus == CONTAINER_OK, "extracting a zero-byte entry succeeds");
        TEST_CHECK(extraByte == EOF, "extracting a zero-byte entry writes exactly nothing");
        if (zeroOutput) fclose(zeroOutput);
    }

    ContainerReader_Close(reader);

    Test_ContainerFileCorruptionMatrix(containerPath, tocKey, payloadKey);
    Test_WriterAbortLeavesNoStaging();

    DeleteFileW(containerPath);
    *outRun = g_testsRun; *outPassed = g_testsPassed;
}
