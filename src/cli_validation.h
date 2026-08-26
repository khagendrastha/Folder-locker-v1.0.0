#ifndef FOLDERLOCKER_CLI_VALIDATION_H
#define FOLDERLOCKER_CLI_VALIDATION_H

#include <wchar.h>
#include "exit_codes.h"

int CliValidation_ValidateLockPaths(const wchar_t* source, const wchar_t* output);
int CliValidation_ValidateUnlockPaths(const wchar_t* container, const wchar_t* destination);

#endif
