/*
 * test_support.h
 *
 * Tiny hand-rolled test-check macro and helpers, shared by every test
 * file in this suite. Each .c file that uses TEST_CHECK must define its
 * own file-scope `static int g_testsRun = 0;` and
 * `static int g_testsPassed = 0;` before including this header --
 * that's a deliberate lightweight contract rather than passing counters
 * through every call, since every test file in this project follows
 * the exact same shape.
 */

#ifndef FOLDERLOCKER_TEST_SUPPORT_H
#define FOLDERLOCKER_TEST_SUPPORT_H

#include <stdio.h>
#include <string.h>
#include <stdbool.h>

#define TEST_CHECK(cond, testName)                                  \
    do {                                                            \
        g_testsRun++;                                               \
        if (cond) {                                                \
            printf("  [PASS] %s\n", testName);                      \
            g_testsPassed++;                                        \
        } else {                                                    \
            printf("  [FAIL] %s  (line %d)\n", testName, __LINE__); \
        }                                                            \
    } while (0)

static inline bool TestSupport_BytesEqual(const unsigned char* a, const unsigned char* b, size_t len)
{
    return memcmp(a, b, len) == 0;
}

static inline bool TestSupport_IsAllZero(const unsigned char* buf, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        if (buf[i] != 0) return false;
    }
    return true;
}

#endif /* FOLDERLOCKER_TEST_SUPPORT_H */
