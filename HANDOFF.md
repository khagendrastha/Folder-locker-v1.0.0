# FolderLocker — Project Handoff

A secure USB folder-locking utility for Windows 10/11, written in C.
Encrypts a folder into a single authenticated, password-protected
container file; can restore it back on demand. Built incrementally,
one module at a time, each reviewed and tested before moving on.

This document is a snapshot for continuing the build in a different
tool. The project's own `docs/` folder (README, Architecture, Security,
DeveloperNotes) has the full narrative detail behind every decision
below — this is the condensed map of it.

---

## Core design decisions

- **Container, not per-file encryption.** Locking a folder replaces it
  with one encrypted file (`MyFolder` → `MyFolder.flkr`) rather than
  encrypting each file in place. Hides file count, sizes, and structure
  from anyone browsing the drive without the password.
- **AES-256-GCM** for all encryption (authenticated — tampering is
  detected, not silently corrupted), **PBKDF2-HMAC-SHA256** for
  password-based key derivation, both via OpenSSL. No hand-rolled
  cryptography anywhere.
- **Key separation via HKDF.** The PBKDF2 master key is never used
  directly — it's expanded (HKDF-SHA256, expand-only) into independent
  subkeys per purpose: `"FolderLocker-v1-verify"`, `-toc`, `-payload`.
  A weakness in one use can't be leveraged against another.
- **Chunked payload encryption** (4 MiB chunks planned), each with its
  own random nonce and with chunk index + total count bound in as GCM
  AAD — prevents reordering/splicing chunks from a different container,
  and means large folders never need to be fully buffered in memory.
- **Constant-time comparison** (`CRYPTO_memcmp`) everywhere secret
  material is compared. **`SecureMem_Zero`** (OPENSSL_cleanse-based,
  survives compiler dead-store elimination) on every buffer that ever
  held a password or key.
- **Security-conscious filesystem handling:** Unicode throughout (wide
  `W`-suffixed Win32 APIs, not ANSI), long paths via `\\?\` prefix
  (not the system-wide long-paths policy), and — importantly —
  **reparse points (symlinks/junctions) are detected and skipped, never
  followed**, during traversal. This isn't a formality: an unfollowed
  symlink is what stops a folder from being used to read/encrypt/delete
  files far outside itself.
- **Threat model, stated plainly:** protects a drive that's lost, stolen,
  or accessed while powered off. Does **not** protect against a
  compromised host machine (keylogger, malware) at the moment of use.

## Architecture: modules and their static libraries

Each functional module is its own **static library project**
(`FolderLockerX.vcxproj`), not source compiled directly into the app.
The main app and the test suite both link the same compiled code for
each — no duplicated or drifting copies. No static library references
another via `ProjectReference`; only the final executables do (a
static lib only needs another's *headers* to compile, not its `.lib`).
`logging` is the one exception — still directly-included source in
every consumer, flagged as a possible future cleanup.

| Module | Status | What it does |
|---|---|---|
| **logging** | ✅ Done | Leveled (DEBUG/INFO/WARN/ERROR), timestamped (`GetLocalTime`), console + file. Enforced contract: never log secrets. |
| **crypto** | ✅ Done | AES-256-GCM (`aes_gcm.c`), PBKDF2 + HKDF (`kdf.c`), CSPRNG (`rng.c`), secure zeroing (`secure_mem.c`). 22 known-answer tests, independently verified in Python first. |
| **password** | ✅ Done | No-echo console entry (`prompt.c`), minimum-strength policy (`policy.c`), a `PasswordVerifier` that checks a password without ever storing it or the master key (`verify.c`). 23 behavioral tests. |
| **filesystem** | ✅ Done | Recursive traversal with a visitor callback (`traverse.c`), `\\?\` extended-path handling (`path_utils.c`), reparse-point safety, empty-directory reporting. Self-contained test fixture (own temp dir, Unicode filename, optional symlink test). |
| **container** | 🚧 In progress | Header serialization, encrypted TOC, authenticated chunk records, and the stateful writer/reader pipeline are implemented. Folder orchestration is still pending. |
| GUI | ⬜ Not started | Lock/unlock wiring, validated configuration, canonical path validation, duplicate-output protection, documented exit codes, and stage progress now exist. |

**Cross-module dependencies:** password depends on crypto (via headers
only). filesystem depends on nothing else — zero cross-module includes.
Container (once built) will depend on crypto for real encryption calls;
it should **not** depend on password or filesystem directly — the
future orchestration layer is what ties everything together, keeping
each module honestly independent and testable alone.

## Test infrastructure

One test executable, `FolderLockerTests.exe`, aggregates every module's
suite:
- `tests/test_support.h` — shared `TEST_CHECK` macro + comparison helpers.
- `tests/test_runner.h` — one `RunXTests(int* outRun, int* outPassed)`
  prototype per module.
- `tests/test_main.c` — calls each, sums results, prints one aggregate
  line, exits 0/1.
- `tests/test_crypto.c`, `tests/test_password.c`, `tests/test_filesystem.c`
  — 22 + 23 + a filesystem count (varies by ~1 depending on whether the
  sandbox running it can create a test symlink) checks respectively.

**Validation approach has been two-layered throughout:**
1. Where possible (crypto, password — pure logic, no Windows-only
   APIs), the real unmodified source was actually compiled and *run*
   in this Linux sandbox against real OpenSSL (headers borrowed from
   Node.js's vendored copy, since no `libssl-dev` was available), as a
   genuine execution check before ever reaching a Windows machine.
2. Where not possible (filesystem — `FindFirstFileW`, and Windows'
   2-byte `wchar_t` vs. Linux's 4-byte `wchar_t` make any Linux stand-in
   meaningless or actively misleading), the module instead got extra-
   careful manual review — and this caught a real bug before shipping
   (see below) — plus an unusually thorough self-contained test file,
   since the person running it on real Windows *is* the primary check.

A bug worth knowing about: `FileSystem_TraverseFolder`'s original
"is this directory empty?" check couldn't distinguish a genuinely empty
directory from one that failed to enumerate at all (permissions, or a
rare TOCTOU race) — both returned the same signal. Fixed by tracking
the skip-counter's delta across each recursive call. Caught by
re-reading the contract carefully, not by a failing test — worth
keeping that habit for the container module, which is higher-stakes
and equally hard to fully validate outside Windows.

## Build system

- Visual Studio 2022, "Desktop development with C++" workload,
  Windows SDK 10.0, toolset v143, C17 (`<LanguageStandard_C>stdc17`
  — **not** `<LanguageStandard>`, which is the C++-only property and
  will throw a confusing build error if swapped by mistake).
- OpenSSL via **vcpkg, classic (non-manifest) mode**:
  ```
  git clone https://github.com/microsoft/vcpkg
  .\vcpkg\bootstrap-vcpkg.bat
  .\vcpkg\vcpkg install openssl:x64-windows
  .\vcpkg\vcpkg integrate install
  ```
  This registers a machine-wide MSBuild props file, so no project
  needs manually configured OpenSSL include/lib paths — only
  `libcrypto.lib` is named explicitly, in the final executables'
  `AdditionalDependencies` (static libraries never need it themselves;
  unresolved OpenSSL symbols in a `.lib` are normal until final link).
- `WarningLevel4` + `TreatWarningAsError` everywhere. `Debug|x64` and
  `Release|x64` only (no Win32/x86 configuration).
- Solution currently has 5 projects: `FolderLocker` (app, still just
  the module-1 skeleton banner — nothing is wired in yet, by design),
  `FolderLockerCrypto`, `FolderLockerPassword`, `FolderLockerFilesystem`
  (static libs), `FolderLockerTests` (combined suite).

## Container module — format helpers in progress

This is where the project is now continuing. The implementation is a
**format-first, deliberately narrower scope** than
"the whole container pipeline" — matching the original roadmap's own
split between "container format" and the "single-container
build/verify pipeline" now implemented below.

**In scope for the container format module:**
- `container/container_types.h` — `ContainerStatus` enum, magic bytes,
  format version, header size, default chunk size (4 MiB).
- `container/container_format.{c,h}` — a `ContainerHeader` struct and
  `ContainerFormat_WriteHeader`/`ReadHeader`, using **manual
  little-endian byte serialization** (never a raw struct dump — avoids
  compiler-specific padding/alignment/endianness surprises). Planned
  132-byte fixed layout: magic(4) + version(2) + reserved(2) +
  flags(4) + salt(16) + iterations(4) + verifyTag(32) + tocNonce(12) +
  tocTag(16) + tocPlaintextLen(8) + tocOffset(8) + payloadOffset(8) +
  chunkSize(4) + chunkCount(4) + totalPlaintextSize(8).
- `container/toc.{c,h}` — `TocBuilder` (init/add-entry/free) and
  `Toc_SerializeAndEncrypt`/`Toc_DecryptAndParse`. Each entry: relative
  path (UTF-16, length-prefixed), isDirectory flag, file size, and its
  offset into one continuous logical "payload stream" (the
  concatenation of every file's bytes in TOC order — directories
  contribute nothing to it).
- `container/chunked_payload.{c,h}` — `ChunkedPayload_WriteChunk`/
  `ReadChunk`, operating **one chunk at a time** (not all-at-once) so
  the real writer can stream arbitrarily large folders without holding
  everything in RAM — this was the entire point of chunking when it was
  first designed. AAD per chunk = 8 bytes: 32-bit chunk index (LE) +
  32-bit total chunk count (LE).

**Implemented in Module 6:** the
stateful `ContainerWriter`/`ContainerReader` that actually opens a real
file, buffers partial chunks across many small `AddFile` calls,
finalizes the header after the fact, and extracts a file back out by
mapping its TOC offset onto the right chunk(s). This is implemented in
`pipeline.{c,h}` using a temporary output file and atomic publication;
original folder deletion remains deferred to orchestration.

**A validation idea worth carrying forward:** unlike the filesystem
module, container format code doesn't *need* to touch `HANDLE`/
`ReadFile`/`WriteFile` directly in its core logic — only the raw I/O
calls do. A small Linux-side shim (`HANDLE` → `FILE*`, `WriteFile`/
`ReadFile` → `fwrite`/`fread`) would let the real, unmodified container
code be compiled and actually run in a Linux sandbox for genuine
execution-based validation, the same way crypto and password were
checked — a meaningfully stronger validation than what was possible for
filesystem. Worth doing given how security-critical this module is.

## Known limitations already flagged in the docs

- PBKDF2 iteration count (600,000, OWASP's current baseline) is a
  placeholder pending real hardware benchmarking — planned for a config
  module, stored per-container rather than hardcoded.
- No `*` masking during password entry (deliberate simplicity choice,
  documented tradeoff, not an oversight).
- UNC network paths (`\\server\share\...`) are rejected outright, not
  supported — needs a different `\\?\UNC\...` prefix form.
- No public "delete originals" primitive yet — deliberately deferred to
  whichever module knows it's actually safe to do so (after a container
  is built and verified).
- `logging` isn't its own static library like the others — worth
  converting if a need arises.

## File manifest (as of the last saved state, end of Module 4)

```
FolderLocker/
├── FolderLocker.sln, .gitignore
├── src/            FolderLocker.vcxproj(.filters), main.c
├── logging/        logger.c/.h
├── crypto/         FolderLockerCrypto.vcxproj, aes_gcm, kdf, rng,
│                   secure_mem, crypto_types (.c/.h each)
├── password/       FolderLockerPassword.vcxproj, prompt, policy,
│                   verify, password_types (.c/.h each)
├── filesystem/      FolderLockerFilesystem.vcxproj, traverse,
│                   path_utils, filesystem_types (.c/.h each)
├── container/       ContainerHeader, encrypted TOC, chunked payload helpers
├── ui/ config/ tests/(besides below) build/  (placeholders)
├── tests/           FolderLockerTests.vcxproj, test_main.c,
│                   test_crypto.c, test_password.c, test_filesystem.c,
│                   test_support.h, test_runner.h
└── docs/            README.md, Architecture.md, Security.md,
                   DeveloperNotes.md  ← full narrative detail lives here
```

The actual source has been re-confirmed against the last package
delivered (`FolderLocker-Module4.zip`) and matches this manifest
exactly. `docs/DeveloperNotes.md` in particular has the full
blow-by-blow of every module's build/test/fix history if more context
is needed than fits here.
