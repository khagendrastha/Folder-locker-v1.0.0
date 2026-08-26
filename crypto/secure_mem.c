/*
 * secure_mem.c
 *
 * See secure_mem.h for the contract.
 */

#include "secure_mem.h"
#include <windows.h>
#include <openssl/crypto.h>
#include "../logging/logger.h"

void SecureMem_Zero(void* buffer, size_t length)
{
    if (buffer == NULL || length == 0) {
        return;
    }
    /* OPENSSL_cleanse is purpose-built to survive dead-store
     * elimination -- see the header comment for why a plain memset()
     * here would not be safe to rely on. */
    OPENSSL_cleanse(buffer, length);
}

bool SecureMem_Lock(void* buffer, size_t length)
{
    if (buffer == NULL || length == 0) {
        return false;
    }

    if (!VirtualLock(buffer, length)) {
        LOG_WARN("SecureMem_Lock: VirtualLock failed for %zu bytes (GetLastError=%lu); "
                 "continuing without the memory lock", length, GetLastError());
        return false;
    }
    return true;
}

void SecureMem_Unlock(void* buffer, size_t length)
{
    if (buffer == NULL || length == 0) {
        return;
    }
    VirtualUnlock(buffer, length);
}
