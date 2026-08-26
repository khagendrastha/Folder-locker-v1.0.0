/*
 * secure_mem.h
 *
 * Helpers for handling secret material (passwords, derived keys,
 * subkeys) in memory. Every buffer that ever holds one of these must
 * be zeroed with SecureMem_Zero() as soon as it's no longer needed --
 * including on error-return paths, not just the happy path.
 */

#ifndef FOLDERLOCKER_CRYPTO_SECURE_MEM_H
#define FOLDERLOCKER_CRYPTO_SECURE_MEM_H

#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Zeroes `length` bytes at `buffer` in a way the compiler cannot
 * optimize away, unlike a plain memset(). A memset() call immediately
 * before a buffer goes out of scope is a textbook case of "dead store
 * elimination" -- the optimizer is allowed to remove it, because from
 * the compiler's point of view nothing ever reads that memory again,
 * so the write has no observable effect on the program. This function
 * survives that optimization.
 */
void SecureMem_Zero(void* buffer, size_t length);

/*
 * Best-effort request that Windows not page this memory out to disk.
 * This is NOT a guarantee: it does not protect against hibernation
 * writing memory to disk, and it cannot retroactively protect memory
 * that was already paged out before this call. Treat it as defense in
 * depth, never as a substitute for zeroing promptly. Returns false if
 * the lock could not be obtained (e.g. the process's working-set quota
 * was exceeded) -- this is not fatal, just log it and continue.
 */
bool SecureMem_Lock(void* buffer, size_t length);

/*
 * Releases a lock obtained via SecureMem_Lock. Safe to call even if
 * the matching SecureMem_Lock call returned false.
 */
void SecureMem_Unlock(void* buffer, size_t length);

#ifdef __cplusplus
}
#endif

#endif /* FOLDERLOCKER_CRYPTO_SECURE_MEM_H */
