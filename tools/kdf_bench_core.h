/*
 * kdf_bench_core.h
 *
 * Shared implementation of the PBKDF2 benchmark (Module 15). Used by
 * BOTH entry points so they can never drift apart:
 *   - tools/kdf_bench.c        -> FolderLockerKdfBench.exe (standalone)
 *   - src/main.c "kdf-bench"   -> FolderLocker.exe kdf-bench (explicit
 *                                 mode of the trusted application binary;
 *                                 some systems' Smart App Control /
 *                             Defender reputation checks block freshly
 *                             built unsigned helper executables, while
 *                             the established app binary runs anywhere)
 *
 * See docs/Security.md ("Iteration policy") for what the numbers mean.
 */

#ifndef FOLDERLOCKER_TOOLS_KDF_BENCH_CORE_H
#define FOLDERLOCKER_TOOLS_KDF_BENCH_CORE_H

#include <stdio.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Runs the benchmark, writing the report to `out`.
 *   targetMs   : desired per-derivation time in milliseconds (50..10000)
 *   refineRuns : repeated measurements at the chosen rung, 1..9; the
 *                median is reported (medians absorb scheduler noise)
 *   quick      : true = probe only the lowest ladder rung and
 *                extrapolate (fast enough for automated smoke tests);
 *                false = measure every rung of the documented ladder
 * Returns a process exit code: 0 success, 2 usage/environment error.
 */
int KdfBench_Run(unsigned int targetMs, int refineRuns, bool quick, FILE* out);

#ifdef __cplusplus
}
#endif

#endif /* FOLDERLOCKER_TOOLS_KDF_BENCH_CORE_H */
