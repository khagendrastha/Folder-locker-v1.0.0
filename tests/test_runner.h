/*
 * test_runner.h
 *
 * One entry point per module's test file, each reporting how many
 * checks it ran and how many passed. tests/test_main.c aggregates
 * these into a single pass/fail summary and exit code.
 */

#ifndef FOLDERLOCKER_TEST_RUNNER_H
#define FOLDERLOCKER_TEST_RUNNER_H

void RunCryptoTests(int* outRun, int* outPassed);
void RunPasswordTests(int* outRun, int* outPassed);
void RunFilesystemTests(int* outRun, int* outPassed);
void RunContainerTests(int* outRun, int* outPassed);
void RunPipelineTests(int* outRun, int* outPassed);
void RunConfigTests(int* outRun, int* outPassed);
void RunCliValidationTests(int* outRun, int* outPassed);
void RunServiceTests(int* outRun, int* outPassed);
void RunSecurityTests(int* outRun, int* outPassed);
void RunCliE2eTests(int* outRun, int* outPassed);
void RunKdfPolicyTests(int* outRun, int* outPassed);

#endif /* FOLDERLOCKER_TEST_RUNNER_H */
