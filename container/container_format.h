#ifndef FOLDERLOCKER_CONTAINER_FORMAT_H
#define FOLDERLOCKER_CONTAINER_FORMAT_H

#include "container_types.h"

#ifdef __cplusplus
extern "C" {
#endif

ContainerStatus ContainerFormat_WriteHeader(FILE* stream, const ContainerHeader* header);
ContainerStatus ContainerFormat_ReadHeader(FILE* stream, ContainerHeader* header);
ContainerStatus ContainerFormat_ValidateHeader(const ContainerHeader* header);

#ifdef __cplusplus
}
#endif

#endif
