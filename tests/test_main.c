/*
 * test_main.c
 *
 * Entry point for FolderLockerTests.exe. Runs every module's test
 * suite and reports a single aggregate pass/fail count and exit code
 * (0 if everything passed, 1 otherwise -- useful for CI later).
 *
 * Individual test files (test_crypto.c, test_password.c, ...) each own
 * their own tests and their own pass/fail counters; this file only
 * calls them and totals the results.
 */

#include <stdio.h>
#include "test_runner.h"
#include "../logging/logger.h"

int main(void)
{
    if (!Logger_Init("folderlocker_tests.log", LOG_LEVEL_DEBUG)) {
        fprintf(stderr, "Fatal: could not open test log file for writing.\n");
        return 1;
    }

    printf("FolderLocker test suite\n");
    printf("========================================================\n");
    /* Unbuffered progress output: if anything crashes mid-suite, every
     * check printed so far must already be visible instead of being lost
     * in a stdio buffer (piped/redirected output is fully buffered). */
    setvbuf(stdout, NULL, _IONBF, 0);

    int totalRun = 0;
    int totalPassed = 0;
    int run = 0;
    int passed = 0;

    RunCryptoTests(&run, &passed);
    totalRun += run;
    totalPassed += passed;

    printf("\n");
    RunPasswordTests(&run, &passed);
    totalRun += run;
    totalPassed += passed;

    printf("\n");
    RunFilesystemTests(&run, &passed);
    totalRun += run;
    totalPassed += passed;

    printf("\n");
    RunContainerTests(&run, &passed);
    totalRun += run;
    totalPassed += passed;

    printf("\n");
    RunPipelineTests(&run, &passed);
    totalRun += run;
    totalPassed += passed;

    printf("\n");
    RunConfigTests(&run, &passed);
    totalRun += run;
    totalPassed += passed;

    printf("\n");
    RunCliValidationTests(&run, &passed);
    totalRun += run;
    totalPassed += passed;

    printf("\n");
    RunServiceTests(&run, &passed);
    totalRun += run;
    totalPassed += passed;

    printf("\n");
    RunSecurityTests(&run, &passed);
    totalRun += run;
    totalPassed += passed;

    printf("\n");
    RunCliE2eTests(&run, &passed);
    totalRun += run;
    totalPassed += passed;

    printf("\n");
    RunKdfPolicyTests(&run, &passed);
    totalRun += run;
    totalPassed += passed;

    printf("\n========================================================\n");
    printf("%d/%d tests passed (all modules)\n", totalPassed, totalRun);

    Logger_Shutdown();

    return (totalPassed == totalRun) ? 0 : 1;
}
