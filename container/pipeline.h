#ifndef FOLDERLOCKER_CONTAINER_PIPELINE_H
#define FOLDERLOCKER_CONTAINER_PIPELINE_H

#include <stdio.h>
#include <wchar.h>
#include "container_format.h"
#include "toc.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ContainerWriter ContainerWriter;
typedef struct ContainerReader ContainerReader;

ContainerStatus ContainerWriter_Open(const wchar_t* outputPath, const ContainerHeader* headerTemplate, const unsigned char tocKey[FL_AES256_KEY_LEN], const unsigned char payloadKey[FL_AES256_KEY_LEN], ContainerWriter** writerOut);
ContainerStatus ContainerWriter_AddDirectory(ContainerWriter* writer, const wchar_t* relativePath);
ContainerStatus ContainerWriter_AddFile(ContainerWriter* writer, const wchar_t* relativePath, FILE* input);
ContainerStatus ContainerWriter_Finalize(ContainerWriter* writer);
void ContainerWriter_Abort(ContainerWriter* writer);

ContainerStatus ContainerReader_Open(const wchar_t* containerPath, const unsigned char tocKey[FL_AES256_KEY_LEN], const unsigned char payloadKey[FL_AES256_KEY_LEN], ContainerReader** readerOut);
void ContainerReader_Close(ContainerReader* reader);
const ContainerHeader* ContainerReader_GetHeader(const ContainerReader* reader);
size_t ContainerReader_GetEntryCount(const ContainerReader* reader);
const TocEntry* ContainerReader_GetEntry(const ContainerReader* reader, size_t index);
ContainerStatus ContainerReader_ExtractEntry(ContainerReader* reader, size_t index, FILE* output);
ContainerStatus ContainerReader_VerifyPayload(ContainerReader* reader);

#ifdef __cplusplus
}
#endif

#endif
