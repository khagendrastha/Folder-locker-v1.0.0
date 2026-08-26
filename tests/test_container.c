#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "../container/container_format.h"
#include "../container/toc.h"
#include "../container/chunked_payload.h"
#include "../crypto/secure_mem.h"
#include "test_support.h"
#include "test_runner.h"

static int g_testsRun = 0;
static int g_testsPassed = 0;

static ContainerHeader ValidHeader(void)
{
    ContainerHeader h;
    memset(&h, 0, sizeof(h));
    memcpy(h.magic, FL_CONTAINER_MAGIC, 4);
    h.version = FL_CONTAINER_VERSION;
    h.iterations = 600000;
    h.tocOffset = FL_CONTAINER_HEADER_SIZE;
    h.tocPlaintextLen = 100;
    h.payloadOffset = FL_CONTAINER_HEADER_SIZE + 100;
    h.chunkSize = FL_CONTAINER_DEFAULT_CHUNK_SIZE;
    return h;
}

static void Test_HeaderRoundTrip(void)
{
    printf("ContainerHeader_RoundTrip:\n");
    ContainerHeader input = ValidHeader();
    FILE* f = NULL;
    tmpfile_s(&f);
    TEST_CHECK(f != NULL, "temporary stream can be created");
    if (!f) return;
    TEST_CHECK(ContainerFormat_WriteHeader(f, &input) == CONTAINER_OK, "header writes successfully");
    rewind(f);
    ContainerHeader output;
    memset(&output, 0, sizeof(output));
    TEST_CHECK(ContainerFormat_ReadHeader(f, &output) == CONTAINER_OK, "header reads and validates successfully");
    TEST_CHECK(memcmp(&input, &output, sizeof(input)) == 0, "header fields survive serialization");
    fclose(f);
}

static void Test_HeaderRejectsBadMagic(void)
{
    printf("ContainerHeader_RejectsBadMagic:\n");
    ContainerHeader h = ValidHeader(); h.magic[0] = 'X';
    TEST_CHECK(ContainerFormat_ValidateHeader(&h) == CONTAINER_ERR_FORMAT, "invalid magic is rejected");
}

/* Module 12: every field the validator is documented to police gets a
 * dedicated rejection case, so a future regression in any single one
 * of them fails THIS matrix rather than surfacing as a mysterious
 * unlock failure downstream. */
static void Test_HeaderValidationMatrix(void)
{
    printf("ContainerHeader_ValidationMatrix:\n");

    ContainerHeader h;

    h = ValidHeader(); h.version = FL_CONTAINER_VERSION + 1;
    TEST_CHECK(ContainerFormat_ValidateHeader(&h) == CONTAINER_ERR_FORMAT,
               "a future format version is rejected");

    h = ValidHeader(); h.reserved = 1;
    TEST_CHECK(ContainerFormat_ValidateHeader(&h) == CONTAINER_ERR_FORMAT,
               "a nonzero reserved field is rejected");

    h = ValidHeader(); h.iterations = 0;
    TEST_CHECK(ContainerFormat_ValidateHeader(&h) == CONTAINER_ERR_FORMAT,
               "a zero iteration count is rejected");

    h = ValidHeader(); h.chunkSize = 0;
    TEST_CHECK(ContainerFormat_ValidateHeader(&h) == CONTAINER_ERR_FORMAT,
               "a zero chunk size is rejected");

    h = ValidHeader(); h.tocOffset = FL_CONTAINER_HEADER_SIZE - 1;
    TEST_CHECK(ContainerFormat_ValidateHeader(&h) == CONTAINER_ERR_FORMAT,
               "a TOC overlapping the fixed header region is rejected");

    h = ValidHeader();
    h.payloadOffset = (uint64_t)(h.tocOffset + h.tocPlaintextLen - 1);
    TEST_CHECK(ContainerFormat_ValidateHeader(&h) == CONTAINER_ERR_FORMAT,
               "payload data overlapping the encrypted TOC is rejected");

    h = ValidHeader(); h.tocPlaintextLen = UINT64_MAX - h.tocOffset + 1;
    TEST_CHECK(ContainerFormat_ValidateHeader(&h) == CONTAINER_ERR_FORMAT,
               "a TOC length that overflows its offset is rejected");

    TEST_CHECK(ContainerFormat_ValidateHeader(NULL) == CONTAINER_ERR_INVALID_ARG,
               "a NULL header is rejected as an invalid argument");
}

static void Test_TocRejectsUnsafePath(void)
{
    printf("Toc_RejectsUnsafePath:\n");
    TocBuilder builder; TocBuilder_Init(&builder);
    TEST_CHECK(TocBuilder_AddEntry(&builder, L"..\\outside.txt", false, 1, 0) == CONTAINER_ERR_FORMAT, "parent traversal path is rejected");
    TEST_CHECK(TocBuilder_AddEntry(&builder, L"C:\\outside.txt", false, 1, 0) == CONTAINER_ERR_FORMAT, "drive-qualified path is rejected");

    /* Module 12 additions: the remaining traversal-escape shapes. */
    TEST_CHECK(TocBuilder_AddEntry(&builder, L"", false, 0, 0) == CONTAINER_ERR_FORMAT,
               "an empty FILE path is rejected (only directories may use the root name)");
    TEST_CHECK(TocBuilder_AddEntry(&builder, L"a\\.\\b.txt", false, 1, 0) == CONTAINER_ERR_FORMAT,
               "an interior . component is rejected");
    TEST_CHECK(TocBuilder_AddEntry(&builder, L"\\absolute.txt", false, 1, 0) == CONTAINER_ERR_FORMAT,
               "a leading-slash absolute path is rejected");
    TocBuilder_Free(&builder);

    /* The empty relative-path directory entry is legal and load-bearing:
     * it is how a wholly empty source folder is recorded. */
    TocBuilder legal; TocBuilder_Init(&legal);
    TEST_CHECK(TocBuilder_AddEntry(&legal, L"", true, 0, 0) == CONTAINER_OK,
               "the empty directory-name entry remains legal for empty roots");
    TocBuilder_Free(&legal);
}

static void Test_TocRoundTrip(void)
{
    printf("Toc_RoundTrip:\n");
    const unsigned char key[FL_AES256_KEY_LEN] = { 0 };
    TocBuilder input; TocBuilder_Init(&input);
    TEST_CHECK(TocBuilder_AddEntry(&input, L"docs\\readme.txt", false, 42, 0) == CONTAINER_OK, "file entry is added");
    TEST_CHECK(TocBuilder_AddEntry(&input, L"empty", true, 0, 42) == CONTAINER_OK, "empty directory entry is added");
    unsigned char nonce[FL_GCM_NONCE_LEN], tag[FL_GCM_TAG_LEN], *cipher = NULL; size_t cipherLen = 0;
    TEST_CHECK(Toc_SerializeAndEncrypt(&input, key, nonce, &cipher, &cipherLen, tag) == CONTAINER_OK, "TOC encrypts successfully");
    TocBuilder output; TocBuilder_Init(&output);
    ContainerStatus parseStatus = Toc_DecryptAndParse(key, nonce, cipher, cipherLen, tag, &output);
    TEST_CHECK(parseStatus == CONTAINER_OK, "TOC decrypts and parses successfully");
    TEST_CHECK(parseStatus == CONTAINER_OK && output.count == 2 && wcscmp(output.entries[0].relativePath, L"docs\\readme.txt") == 0 && !output.entries[0].isDirectory && output.entries[1].isDirectory, "TOC entries survive round trip");
    if (cipher) { SecureMem_Zero(cipher, cipherLen); free(cipher); }
    TocBuilder_Free(&input); TocBuilder_Free(&output);
}

static void Test_ChunkRoundTripAndTamper(void)
{
    printf("ChunkedPayload_RoundTripAndTamper:\n");
    const unsigned char key[FL_AES256_KEY_LEN] = { 1 };
    const unsigned char plain[] = "payload chunk data";
    unsigned char* record = NULL; size_t recordLen = 0;
    TEST_CHECK(ChunkedPayload_Encrypt(key, 0, 1, plain, sizeof(plain) - 1, &record, &recordLen) == CONTAINER_OK, "chunk encrypts successfully");
    unsigned char recovered[sizeof(plain)];
    TEST_CHECK(ChunkedPayload_Decrypt(key, 0, 1, record, recordLen, recovered, sizeof(plain) - 1) == CONTAINER_OK && memcmp(plain, recovered, sizeof(plain) - 1) == 0, "chunk decrypts successfully");
    if (record) {
        record[recordLen - 1] ^= 1;
        TEST_CHECK(ChunkedPayload_Decrypt(key, 0, 1, record, recordLen, recovered, sizeof(plain) - 1) == CONTAINER_ERR_AUTH_FAILED, "tampered chunk is rejected");
    } else {
        TEST_CHECK(false, "tampered chunk is rejected");
    }
    free(record);
}

void RunContainerTests(int* outRun, int* outPassed)
{
    printf("--- Container module tests ---\n");
    g_testsRun = 0; g_testsPassed = 0;
    Test_HeaderRoundTrip(); Test_HeaderRejectsBadMagic(); Test_HeaderValidationMatrix(); Test_TocRejectsUnsafePath(); Test_TocRoundTrip(); Test_ChunkRoundTripAndTamper();
    *outRun = g_testsRun; *outPassed = g_testsPassed;
}
