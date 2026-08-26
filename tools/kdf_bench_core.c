/*
 * kdf_bench_core.c
 *
 * Measures FolderLocker's PRODUCTION key-derivation path
 * (Kdf_DeriveMasterKey: PBKDF2-HMAC-SHA256 via OpenSSL, exactly what
 * lock/unlock/change-password execute) and recommends an iteration
 * count for NEW containers such that one derivation takes roughly the
 * target time (default: 500 ms, the window docs/Security.md has named
 * since Module 2).
 *
 * Secret handling: the password is a fixed, PUBLIC fixture string
 * compiled in here; it is never printed. Derived keys are zeroed after
 * every measurement and never printed or logged. No log file is used.
 */

#include "kdf_bench_core.h"
#include <windows.h>
#include <stdlib.h>
#include <string.h>
#include "../crypto/kdf.h"
#include "../crypto/crypto_types.h"
#include "../crypto/secure_mem.h"

/* The iteration ladder candidates for new containers. Ordered, strictly
 * increasing, all >= FL_PBKDF2_MIN_ITERATIONS. Documented in
 * docs/Security.md so recommendations are comparable across machines. */
static const unsigned int LADDER[] = {
    100000u, 200000u, 400000u, 600000u, 800000u,
    1000000u, 1250000u, 1500000u, 2000000u
};
#define LADDER_COUNT (sizeof(LADDER) / sizeof(LADDER[0]))

/* Fixed, deterministic, PUBLIC benchmark inputs (never randomized, so
 * runs are reproducible; never printed). 33 chars: representative of
 * the passphrase lengths users are encouraged to choose, long enough
 * that per-call overhead is dominated by the KDF itself. */
static const char BENCH_PASSWORD[] = "folderlocker-public-benchmark-fixture";
static const unsigned char BENCH_SALT[FL_PBKDF2_SALT_LEN] = {
    0xA5, 0x3C, 0x7E, 0x11, 0xD8, 0x40, 0x92, 0x6B,
    0xF0, 0x25, 0x58, 0xCD, 0x83, 0x1A, 0x67, 0xE9
};

static double MillisecondsBetween(LARGE_INTEGER start, LARGE_INTEGER end, LARGE_INTEGER frequency)
{
    return (double)(end.QuadPart - start.QuadPart) * 1000.0 / (double)frequency.QuadPart;
}

/* One timed call of the exact production derivation. Returns false if
 * the KDF fails (an OpenSSL problem, not a slow machine). */
static bool TimeDerivation(unsigned int iterations, double* msOut, LARGE_INTEGER frequency)
{
    unsigned char masterKey[FL_MASTER_KEY_LEN];
    LARGE_INTEGER start, end;
    QueryPerformanceCounter(&start);
    CryptoStatus status = Kdf_DeriveMasterKey(BENCH_PASSWORD, sizeof(BENCH_PASSWORD) - 1,
                                              BENCH_SALT, iterations, masterKey);
    QueryPerformanceCounter(&end);
    SecureMem_Zero(masterKey, sizeof(masterKey));
    if (status != CRYPTO_OK) return false;
    *msOut = MillisecondsBetween(start, end, frequency);
    return true;
}

static int CompareDoubles(const void* a, const void* b)
{
    double da = *(const double*)a, db = *(const double*)b;
    return (da > db) - (da < db);
}

static double MedianOf(double* samples, int count)
{
    qsort(samples, (size_t)count, sizeof(double), CompareDoubles);
    return samples[count / 2];
}

static void PrintMachineHeader(FILE* out, unsigned int targetMs)
{
    wchar_t cpuName[128] = L"unknown";
    DWORD cpuSize = 128;
    (void)RegGetValueW(HKEY_LOCAL_MACHINE,
                       L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0",
                       L"ProcessorNameString", RRF_RT_REG_SZ, NULL, cpuName, &cpuSize);
    SYSTEM_INFO sysInfo;
    GetSystemInfo(&sysInfo);

    /* RtlGetVersion avoids the GetVersionEx compatibility shim lying
     * about the Windows version to old manifests. */
    typedef LONG (WINAPI* RtlGetVersionFn)(PRTL_OSVERSIONINFOW);
    RTL_OSVERSIONINFOW osInfo;
    memset(&osInfo, 0, sizeof(osInfo));
    osInfo.dwOSVersionInfoSize = sizeof(osInfo);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    RtlGetVersionFn rtlGetVersion = ntdll ? (RtlGetVersionFn)(void*)GetProcAddress(ntdll, "RtlGetVersion") : NULL;
    if (rtlGetVersion && rtlGetVersion(&osInfo) != 0) osInfo.dwMajorVersion = 0;

    fprintf(out, "PBKDF2 benchmark\n");
    fprintf(out, "----------------\n");
    fprintf(out, "Algorithm      : PBKDF2-HMAC-SHA256 (OpenSSL PKCS5_PBKDF2_HMAC, production path)\n");
    fprintf(out, "Build          : %s\n",
#ifdef NDEBUG
            "Release"
#else
            "Debug (timings are not representative of shipped performance)"
#endif
    );
    fprintf(out, "CPU            : %ls (%lu logical processors)\n",
            cpuName, (unsigned long)sysInfo.dwNumberOfProcessors);
    if (osInfo.dwMajorVersion != 0) {
        fprintf(out, "OS             : Windows %lu.%lu (build %lu)\n",
                (unsigned long)osInfo.dwMajorVersion, (unsigned long)osInfo.dwMinorVersion,
                (unsigned long)osInfo.dwBuildNumber);
    }
    fprintf(out, "Inputs         : fixed public fixture password + fixed 16-byte salt (deterministic)\n");
    fprintf(out, "Secrets        : none used, none printed; derived keys zeroed after each run\n");
    fprintf(out, "Target runtime : %u ms per derivation\n", targetMs);
    fprintf(out, "\n%-12s %14s\n", "Iterations", "Time (ms)");
}

int KdfBench_Run(unsigned int targetMs, int refineRuns, bool quick, FILE* out)
{
    if (!out || targetMs < 50u || targetMs > 10000u || refineRuns < 1 || refineRuns > 9) return 2;

    LARGE_INTEGER frequency;
    if (!QueryPerformanceFrequency(&frequency)) {
        fprintf(out, "QueryPerformanceFrequency failed\n");
        return 2;
    }

    PrintMachineHeader(out, targetMs);

    /* Warm-up: one cheap derivation so first-call OpenSSL/provider init
     * costs do not pollute the first measured rung. Not reported. */
    double warmup = 0.0;
    if (!TimeDerivation(1000u, &warmup, frequency)) {
        fprintf(out, "PBKDF2 derivation failed during warm-up\n");
        return 2;
    }

    /* Phase 1: measure every ladder rung once -- or, in quick mode,
     * probe only the lowest rung and extrapolate the rest linearly
     * (PBKDF2 cost scales essentially linearly with round count). */
    double rungMs[LADDER_COUNT] = {0};
    if (quick) {
        double low;
        if (!TimeDerivation(LADDER[0], &low, frequency)) return 2;
        for (size_t i = 0; i < LADDER_COUNT; i++) {
            rungMs[i] = low * (double)LADDER[i] / (double)LADDER[0];
        }
        fprintf(out, "%-12u %14.1f  (probe; remaining rungs extrapolated)\n", LADDER[0], low);
    } else {
        for (size_t i = 0; i < LADDER_COUNT; i++) {
            if (!TimeDerivation(LADDER[i], &rungMs[i], frequency)) {
                fprintf(out, "PBKDF2 derivation failed at %u iterations\n", LADDER[i]);
                return 2;
            }
            fprintf(out, "%-12u %14.1f\n", LADDER[i], rungMs[i]);
        }
    }

    /* Phase 2: pick the rung whose estimate is closest to the target,
     * then refine it with repeated measurements and report the median. */
    size_t best = 0;
    double bestDelta = -1.0;
    for (size_t i = 0; i < LADDER_COUNT; i++) {
        double delta = rungMs[i] > (double)targetMs ? rungMs[i] - (double)targetMs
                                                    : (double)targetMs - rungMs[i];
        if (bestDelta < 0.0 || delta < bestDelta) { bestDelta = delta; best = i; }
    }

    double samples[9];
    for (int r = 0; r < refineRuns; r++) {
        if (!TimeDerivation(LADDER[best], &samples[r], frequency)) {
            fprintf(out, "PBKDF2 derivation failed during refinement\n");
            return 2;
        }
    }
    double refinedMedian = MedianOf(samples, refineRuns);
    if (!quick) fprintf(out, "%-12u %14.1f  <- median of %d runs at the selected rung\n",
                        LADDER[best], refinedMedian, refineRuns);

    /* Clamp into the enforced bounds so a recommendation can never point
     * outside what ContainerFormat_ValidateHeader accepts anyway. */
    unsigned int recommended = LADDER[best];
    const char* clampNote = "";
    if (recommended < FL_PBKDF2_MIN_ITERATIONS) { recommended = FL_PBKDF2_MIN_ITERATIONS; clampNote = " (clamped to minimum)"; }
    if (recommended > FL_PBKDF2_MAX_ITERATIONS) { recommended = FL_PBKDF2_MAX_ITERATIONS; clampNote = " (clamped to maximum)"; }

    fprintf(out, "\nRecommended default: %u%s\n", recommended, clampNote);
    fprintf(out, "Policy: nearest ladder rung to a %u ms median derivation\n", targetMs);
    fprintf(out, "This value is specific to THIS machine and build; re-run the tool on\n");
    fprintf(out, "representative deployment hardware before changing the compiled default.\n");
    fprintf(out, "Existing containers always use their OWN stored iteration count;\n");
    fprintf(out, "changing the default affects newly created containers only.\n");
    return 0;
}
