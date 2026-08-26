/*
 * kdf_bench.c -- FolderLockerKdfBench.exe  (standalone helper)
 *
 * Thin CLI wrapper around the shared benchmark core (kdf_bench_core.c).
 * Both this standalone binary and the "FolderLocker kdf-bench" explicit
 * mode call the same KdfBench_Run() so the numbers can never drift.
 *
 * Some Windows security layers (Smart App Control, Defender reputation
 * heuristics) block freshly built unsigned helper executables by name.
 * The recommended path is therefore "FolderLocker kdf-bench", which
 * runs inside the already-trusted application binary.  This standalone
 * build is kept for CI, quick local checks after renaming the exe, and
 * as a code-signed distribution artefact once signing is in place.
 *
 * Usage:
 *   FolderLockerKdfBench.exe [--target-ms N] [--runs N] [--quick]
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "kdf_bench_core.h"

int wmain(int argc, wchar_t** argv)
{
    unsigned int targetMs = 500u;
    int refineRuns = 3;
    bool quick = false;

    for (int i = 1; i < argc; i++) {
        if (wcscmp(argv[i], L"--target-ms") == 0 && i + 1 < argc) {
            unsigned long parsed = wcstoul(argv[++i], NULL, 10);
            if (parsed < 50u || parsed > 10000u) {
                fprintf(stderr, "--target-ms must be between 50 and 10000\n");
                return 2;
            }
            targetMs = (unsigned int)parsed;
        } else if (wcscmp(argv[i], L"--runs") == 0 && i + 1 < argc) {
            unsigned long parsed = wcstoul(argv[++i], NULL, 10);
            if (parsed < 1u || parsed > 9u) {
                fprintf(stderr, "--runs must be between 1 and 9\n");
                return 2;
            }
            refineRuns = (int)parsed;
        } else if (wcscmp(argv[i], L"--quick") == 0) {
            quick = true;
        } else {
            fprintf(stderr, "unknown argument '%ls'\n", argv[i]);
            return 2;
        }
    }

    return KdfBench_Run(targetMs, refineRuns, quick, stdout);
}
