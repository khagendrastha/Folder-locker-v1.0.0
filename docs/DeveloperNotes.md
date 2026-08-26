# Developer Notes

## Build environment

- Visual Studio 2022 or later, "Desktop development with C++" workload.
- Toolset: v143. Windows SDK: 10.0 (latest installed is fine).
- Configurations: `Debug|x64` and `Release|x64`. No Win32 (x86)
  configuration for now — add one later if a 32-bit target is actually
  needed; skipped for now to keep the project file simpler while the
  architecture is still moving.
- Warning level 4, warnings-as-errors, on both configurations. If a
  warning shows up and the instinct is to suppress it locally, stop and
  ask why it's firing first — especially anything about signedness,
  truncation, or uninitialized values in the crypto/container modules
  once they exist.

## Note on this environment

This project was scaffolded in a Linux sandbox without access to
MSVC/mingw, so the `.vcxproj`/`.sln` files and Windows-API-using C code
were written carefully by hand but **not compiled here**. First thing
to do after opening the solution in Visual Studio: a clean build of
module 1 before touching anything else, to catch any typo in the
project file or API usage. See `Security.md` and the Testing section of
each module's chat writeup for what to expect.

## MSBuild gotcha: LanguageStandard vs LanguageStandard_C

Every `.vcxproj` in this solution targets C17. In MSBuild's `CL` task,
the C and C++ standard-version dials are **two separate XML elements**,
not one:

- `<LanguageStandard>` — controls `/std:c++NN` (valid values:
  `stdcpp14`, `stdcpp17`, `stdcpp20`, `stdcpplatest`). This project is
  pure C, so this element should not appear at all.
- `<LanguageStandard_C>` — controls `/std:cNN` (valid values: `stdc11`,
  `stdc17`, `stdclatest`). This is the one we actually want, set to
  `stdc17` in every configuration.

An earlier version of these project files used `<LanguageStandard>` by
mistake, which produced this build error in Visual Studio:
```
Element <LanguageStandard> has an invalid value of "stdc17".
Invalid parameters passed to the Microsoft.Build.CPPTasks.CL task.
```
`stdc17` genuinely isn't a valid value for `<LanguageStandard>` — it's
only valid for `<LanguageStandard_C>`, which is exactly what made the
error message a little confusing at first glance. Worth remembering
this distinction if a future module's `.vcxproj` edits reintroduce it,
or if this project ever mixes in a `.cpp` file.

## Coding conventions

- C17, Windows API preferred over CRT equivalents where both exist and
  the project already depends on Windows anyway (e.g. `GetLocalTime`
  over `localtime_s` in the logger — see the comment in `logger.c` for
  the specific reasoning).
- No global mutable state outside of a module's own `.c` file (`static`
  only, never exposed via a header). The logger is the first instance
  of this: `g_logFile`, `g_minLevel`, `g_initDone` are all `static` in
  `logger.c` and touched only through `Logger_*` functions.
- Every `.c` file pairs with a `.h` that describes the *contract*, not
  just the signatures — see `logger.h`'s comment block for the pattern
  we'll repeat (especially important for the crypto and password
  modules, where the contract includes security invariants, not just
  types).
- Secure/`_s` CRT variants (`fopen_s`, `_vsnprintf_s`, etc.) used
  throughout instead of their unsafe counterparts.

## Module 1 — what was built

- Solution/project skeleton for a Windows x64 console app (VS2022,
  v143, C17).
- Full directory layout for all planned modules (currently placeholders
  outside of `src/` and `logging/`).
- Logging module: leveled (`DEBUG`/`INFO`/`WARN`/`ERROR`), timestamped
  via `GetLocalTime`, writes to both console (errors/warnings to
  `stderr`) and an append-mode log file, flushes every line.
- `main.c` exercises the logger and prints a startup banner. No locking
  logic yet.

### Known limitations / tracked improvements

- **Not thread-safe.** `Logger_Log` has no locking around the shared
  `FILE*`. Fine for now since the program is single-threaded; must be
  revisited (likely a `CRITICAL_SECTION`) before any module introduces
  concurrency (e.g. parallel chunk encryption).
- **No log rotation.** `folderlocker.log` grows unbounded across runs.
  Acceptable for development; worth a size- or date-based rotation
  policy before this is a real shipped tool.
- **Fixed 1024-byte message buffer** in `Logger_Log`. Long messages are
  truncated rather than dynamically allocated — reasonable for a
  logger (we don't want a logging call to itself fail from allocation
  pressure), but worth knowing if a future module tries to log
  something large like a full path list.
- **No verbosity control from the config module yet** — `LOG_LEVEL_DEBUG`
  is hardcoded in `main.c`. Once the config module exists, this should
  read from it instead.

## Module 2 — what was built

- `crypto/crypto_types.h` — shared constants (key/nonce/tag/salt
  lengths) and the `CryptoStatus` enum used across every crypto
  submodule.
- `crypto/aes_gcm.{c,h}` — AES-256-GCM encrypt/decrypt via OpenSSL's
  EVP API.
- `crypto/kdf.{c,h}` — PBKDF2-HMAC-SHA256 master key derivation, and
  HKDF-SHA256 (expand-only) purpose-specific subkey derivation via the
  `EVP_KDF` provider API.
- `crypto/rng.{c,h}` — CSPRNG wrapper around `RAND_bytes`.
- `crypto/secure_mem.{c,h}` — `OPENSSL_cleanse`-based zeroing, plus
  best-effort `VirtualLock`/`VirtualUnlock` wrappers.
- `crypto/FolderLockerCrypto.vcxproj` — new static library project
  compiling the five files above.
- `tests/test_crypto.c` + `tests/FolderLockerTests.vcxproj` — a
  hand-rolled known-answer test suite (22 checks), linked against the
  crypto static library.
- `FolderLocker.sln` updated to include both new projects, with proper
  configuration mappings and a project reference from the test project
  to the crypto library.

### Setting up OpenSSL (required before building)

This project uses vcpkg in **classic mode** (not manifest mode) so no
`vcpkg.json`/baseline pinning is needed in the repo:

```
git clone https://github.com/microsoft/vcpkg
.\vcpkg\bootstrap-vcpkg.bat
.\vcpkg\vcpkg install openssl:x64-windows
.\vcpkg\vcpkg integrate install
```

`vcpkg integrate install` registers a machine-wide MSBuild props/targets
file that every VC++ project picks up automatically, so
`FolderLockerCrypto.vcxproj` and `FolderLockerTests.vcxproj` don't need
any manually configured OpenSSL include or library paths -- only
`libcrypto.lib` is named explicitly, in the test project's
`AdditionalDependencies` (the exe that finally links needs it; the
static library project does not, since unresolved OpenSSL symbols in a
`.lib` are normal and get resolved at the final link stage).

If you'd rather point at a manually-installed OpenSSL (e.g. from
`https://slproweb.com/products/Win32OpenSSL.html`) instead of vcpkg,
add its `include` directory to `AdditionalIncludeDirectories` and its
`lib` directory to `Linker > General > Additional Library Directories`
in the relevant project properties.

### Validation methodology for the known-answer tests

Every expected value in `test_crypto.c` (AES-256-GCM ciphertext/tag,
PBKDF2 output, HKDF subkeys) was generated independently in Python —
using the `cryptography` library, which is itself OpenSSL-backed — and
each result was asserted correct (round-trip decrypt, tamper detection,
domain separation) *before* being transcribed into C, to remove hand-
typed "expected" values as a source of error.

Beyond that: since this sandbox has no Windows/MSVC toolchain, the real
project source (`crypto/aes_gcm.c`, `crypto/kdf.c`, `crypto/rng.c`,
`crypto/secure_mem.c`'s `SecureMem_Zero`, and `tests/test_crypto.c`,
completely unmodified) was actually compiled and linked on Linux against
the system's real OpenSSL 3.0.13, using OpenSSL headers vendored with
Node.js (the only complete header set available in the sandbox) to get
past the missing `libssl-dev` package. Only the Windows-specific halves
of `logging/logger.c` and `secure_mem.c`'s `SecureMem_Lock`/`Unlock`
(which call `GetLocalTime`, `fopen_s`, `VirtualLock`, etc.) were swapped
for throwaway Linux stand-ins implementing the exact same header
contract — those two functions aren't exercised by any known-answer
test anyway. Result: all 22 checks passed, with zero compiler warnings
under `-Wall -Wextra -Werror`.

This is real evidence the crypto logic is correct, but it is **not** a
substitute for actually building this solution in Visual Studio. First
thing to do after pulling this module: build `FolderLockerTests` and
confirm `22/22 tests passed` locally, to catch anything specific to the
MSVC toolchain or the Windows-only code paths that this sandbox
couldn't exercise.

**Confirmed on real Windows + MSVC + vcpkg OpenSSL: 22/22 tests passed.**
This closes the loop the Linux-side validation above couldn't reach —
the actual toolchain this project ships on has now run the actual
build and gotten the actual known-answer results, not just a
sandbox stand-in.

### Known limitations / tracked improvements

- **PBKDF2 iteration count is not yet benchmarked or fixed.** Callers
  currently pass it explicitly (the test suite uses 100,000 for speed,
  which is a *test* value, not a production recommendation). A
  benchmarking helper to pick a real default (targeting ~0.5s on
  representative hardware) is planned for a later module, and the
  chosen value must be stored per-container, not hardcoded, so it can
  be increased later without breaking existing containers.
- **HKDF uses expand-only mode, not full Extract-then-Expand.** This
  was a deliberate choice (see `kdf.h` and `Security.md`), not an
  oversight -- flagged here in case a future security review wants to
  revisit it.
- **`logging` is still built as directly-included source**, not a
  static library like `crypto` now is -- meaning `FolderLocker.vcxproj`
  and `FolderLockerTests.vcxproj` each compile their own copy of
  `logger.c`. Harmless today; worth converting to match the
  `FolderLockerCrypto` pattern if a third consumer shows up.
- **No `.vcxproj.filters` files for the new crypto/tests projects** —
  cosmetic Solution Explorer grouping only, skipped to keep this round
  focused; the main app project has one from module 1 as the reference
  pattern if this gets added later.
- **Password strength/length policy is intentionally not enforced in
  `Kdf_DeriveMasterKey`** -- it belongs to the password module, not
  here. The crypto layer only rejects a NULL/zero-length password.

## Module 3 — what was built

- `password/password_types.h` — shared constants (`FL_PASSWORD_MAX_LEN`,
  `FL_PASSWORD_MIN_LEN`) and the `PasswordStatus` enum, mirroring the
  pattern `crypto_types.h` set in module 2.
- `password/prompt.{c,h}` — `Password_PromptHidden` (no-echo console
  password entry via `SetConsoleMode`/`GetConsoleMode`) and
  `Password_PromptWithConfirmation` (prompts twice, requires a match).
- `password/policy.{c,h}` — minimum password strength policy: length
  check plus a small common-password blocklist.
- `password/verify.{c,h}` — `PasswordVerifier_Create` /
  `_Check` / `_ChangePassword`, built directly on the crypto module's
  `Kdf_DeriveMasterKey`/`Kdf_DeriveSubkey`.
- `password/FolderLockerPassword.vcxproj` — new static library project,
  same pattern as `FolderLockerCrypto.vcxproj`.
- `tests/test_password.c` — 23 behavioral tests (not known-answer
  vectors -- see the comment at the top of that file for why that's
  the right call at this layer, not a gap in rigor).
- `FolderLocker.sln` updated with the new project and its build
  configuration mappings.

### Test infrastructure refactor (small, done alongside module 3)

Adding a second test file was a natural point to remove duplication
that would otherwise have crept in:

- `tests/test_support.h` — the `TEST_CHECK` macro and two tiny
  comparison helpers (`TestSupport_BytesEqual`, `TestSupport_IsAllZero`),
  now shared by every test file instead of each redefining them.
- `tests/test_runner.h` + `tests/test_main.c` — `test_crypto.c`'s
  standalone `main()` became `RunCryptoTests(int* outRun, int* outPassed)`,
  and `test_password.c` follows the same shape as `RunPasswordTests()`.
  `test_main.c` is now the one shared entry point: it calls both, sums
  the results, and prints one aggregate `N/M tests passed` line.

This is the same static-library-style reasoning as the crypto/password
split above, applied to test code: one shared piece of infrastructure
instead of two copies that could quietly drift apart.

### Validation methodology

Same approach as module 2: since this sandbox has no Windows/MSVC
toolchain, the real, unmodified `crypto/*.c`, `password/policy.c`,
`password/verify.c`, and the full `tests/*.c` suite were compiled and
run on Linux against the system's real OpenSSL 3.0.13 (headers vendored
with Node.js, same as module 2). **`password/prompt.c` was deliberately
excluded from this pass** — it's fundamentally Windows-console-specific
(`SetConsoleMode`, `GetConsoleMode`), and no automated test calls it,
since scripting real interactive keyboard input isn't practical.
Result: all 45 checks (22 crypto + 23 password) passed, zero compiler
warnings under `-Wall -Wextra -Werror`.

**This means `prompt.c` specifically has NOT been validated by this
sandbox at all** -- it only compiled successfully by visual review
against the documented Win32 console API sequence. Manually confirm
after building in Visual Studio:
1. `FolderLockerTests.exe` still reports `45/45 tests passed` (proves
   nothing regressed in the parts that could be tested here).
2. Separately and manually: write a tiny throwaway call to
   `Password_PromptHidden` somewhere reachable (or wait for the
   container module, which will be the first real caller) and confirm
   (a) typed characters produce no visible output, (b) Backspace
   correctly removes the last character, (c) Enter submits, and (d) the
   value read back matches what was actually typed.

### Known limitations / tracked improvements

- **`prompt.c` has no automated test coverage** (see above) -- this is
  a structural limitation of testing interactive console I/O, not an
  oversight; flagged here so it doesn't get assumed "tested" later.
- **No `*` masking during password entry** -- deliberate simplicity
  tradeoff, see `prompt.h` and `Security.md`.
- **Common-password list in `policy.c` is small and hardcoded** -- a
  real breach-corpus check (e.g. k-anonymity lookup against a known
  compromised-password dataset) would be stronger, and was
  deliberately scoped out of this module to avoid a network dependency.
- **`PasswordVerifier_ChangePassword` only handles the password side.**
  Once the container module exists, changing a password must also
  re-wrap the TOC/payload subkeys under the new master key -- this
  function does not and should not know about that; it's documented in
  `verify.h` as the container module's responsibility.
- **`FL_PBKDF2_PROVISIONAL_ITERATIONS` (600,000) is still a placeholder**
  pending real benchmarking, same caveat as module 2.

## Module 4 — what was built

- `filesystem/filesystem_types.h` — shared constants and the
  `FileSystemStatus` enum, same pattern as the other modules.
- `filesystem/path_utils.{c,h}` — `FileSystem_ToExtendedLengthPath`,
  converting any input path to a fully-qualified `\\?\`-prefixed
  absolute path, bypassing `MAX_PATH` unconditionally.
- `filesystem/traverse.{c,h}` — `FileSystem_TraverseFolder`, recursive
  visitor-callback-based folder traversal with Unicode support,
  reparse-point safety, and empty-directory reporting.
- `filesystem/FolderLockerFilesystem.vcxproj` — new static library
  project, same pattern as crypto/password.
- `tests/test_filesystem.c` — builds its own temp-directory fixture
  (including a Unicode filename requiring a UTF-16 surrogate pair),
  tests against it, and cleans up afterward. The symlink/reparse-point
  test attempts to create a real test symlink and prints `[SKIP]`
  (not `[FAIL]`) if that fails -- creating a symlink can require
  Developer Mode or elevation depending on the machine, which is an
  environment fact, not a bug in this code.
- `FolderLocker.sln` updated with the new project and its build
  configuration mappings.

### This module could NOT be validated in this sandbox at all

Modules 2 and 3 were compiled and actually run against real OpenSSL on
Linux before being handed over. **This module could not get that same
treatment**, for two structural reasons: `FindFirstFileW`,
`WIN32_FIND_DATAW`, `GetFullPathNameW`, and reparse-point handling have
no Linux equivalent, and Windows' `wchar_t` is 2 bytes (UTF-16) while
Linux's is 4 bytes (UTF-32) -- so even a hypothetical POSIX stand-in
would not actually be exercising the real code path, and a "pass"
would risk being actively misleading rather than merely incomplete.

Given that, this module's correctness rests entirely on careful manual
review here, and **must** be confirmed by actually building and running
`FolderLockerTests.exe` on your machine. The test file was written to
be as thorough as possible specifically because of this gap -- it's
not a substitute for that review, but it's the best mechanical check
available before a human (you) runs it for real.

### A bug caught by review, not by a test (worth reading)

While re-reading `FileSystem_TraverseFolder`'s contract during
implementation, I found that its "is this directory empty?" check
(`itemCount == 0` returned from the recursive helper) was ambiguous:
it could not distinguish a genuinely empty directory from one where
`FindFirstFileW` itself failed to enumerate at all (a permissions
problem, or a rare time-of-check-to-time-of-use race between an
earlier existence check and the actual enumeration call) -- both paths
returned exactly 0. Left unfixed, a directory that failed to read
would have been silently misreported as empty, rather than surfaced as
an error.

Fixed by tracking the skip-counter delta across each recursive call:
a real enumeration failure always bumps the skip counter by exactly
one for itself, while a truly empty directory bumps it by zero. Also
had to make sure this worked even when the caller passes `NULL` for
`outSkippedCount` (documented as optional) -- the count is now always
tracked internally via a local variable in `FileSystem_TraverseFolder`,
copied out to the caller's pointer only if it isn't `NULL`, so the
disambiguation logic always has real data to compare against
regardless of what the caller asked to see.

No test in `test_filesystem.c` actually exercises this specific race
(it would require deleting a directory out from under the traversal at
exactly the right instant, which isn't practical to script reliably).
This was caught by re-reading the return-value contract line by line,
not by a red test turning green -- exactly the kind of check that
matters more, not less, when a module can't be compile-checked here at
all.

### Known limitations / tracked improvements

- **UNC paths (`\\server\share\...`) are not supported** --
  `FileSystem_ToExtendedLengthPath` returns `FS_ERR_UNSUPPORTED_PATH`
  rather than silently producing a wrong path. Adding support means
  producing the `\\?\UNC\server\share\...` prefix form instead of
  plain `\\?\`, which is a small, well-scoped addition for later
  (network shares aren't the primary use case for a USB folder locker,
  so this was deliberately deprioritized).
- **The main app (`FolderLocker.exe`) still doesn't call any of
  crypto, password, or filesystem yet** -- same deferred-integration
  pattern as modules 2 and 3, for the same reason: validate each piece
  standalone first, wire them together once the container module gives
  them something concrete to do together.
- **`FindFirstFileW` (not `FindFirstFileExW`)** is used for simplicity
  and because it's the more universally recognized form for a teaching
  project; `FindFirstFileExW` with `FindExInfoBasic` is a documented
  minor performance improvement (skips retrieving 8.3 short names)
  worth considering later, not a correctness concern now.
- **No public "delete recursively" primitive yet.** The recursive
  delete used to build/tear down the test fixture is test-only
  infrastructure in `test_filesystem.c`, not part of the shipped
  module -- real recursive deletion (deleting a folder's original
  plaintext contents after a container is verified) is deliberately
  deferred to the container module, which is the one that will know
  when it's actually safe to do so.

## Module 15 — what was built

Benchmark-driven PBKDF2 iteration policy and denial-of-service hardening:

**DoS fix (container_format.c):** `ContainerFormat_ValidateHeader` now
rejects iteration counts outside `[FL_PBKDF2_MIN_ITERATIONS,
FL_PBKDF2_MAX_ITERATIONS]` (10,000..100,000,000). Previously it only
rejected zero, allowing an attacker-crafted header to demand ~4.29
billion rounds (hours of CPU).

**Shared bounds (crypto/crypto_types.h):** `FL_PBKDF2_MIN_ITERATIONS`
and `FL_PBKDF2_MAX_ITERATIONS` are the single source of truth, used by
config validation, container-load validation, and the benchmark clamp.

**Default iterations:** `FL_PBKDF2_DEFAULT_ITERATIONS` (2,000,000) is
now defined in `crypto/crypto_types.h` with a measured justification
(~454 ms median on Ryzen 7 5700U, Release build). This replaces the
unmeasured 600,000 provisional constant. `Config_SetDefaults` and
`PasswordVerifier_Create` both reference the shared constant.

**Benchmark tool:** `tools/kdf_bench_core.{c,h}` contains the shared
measurement logic (ladder of 9 rungs, warm-up, median refinement). Two
thin front-ends use it:
- `tools/kdf_bench.c` → `FolderLockerKdfBench.exe` (standalone)
- `src/main.c kdf-bench` → explicit mode of `FolderLocker.exe`

The explicit mode is the primary path because Smart App Control /
Defender reputation checks may block freshly built unsigned helper
executables by name; the established application binary is always
trusted.

**Test file:** `tests/test_kdf_policy.c` (31 checks) covers header
iteration bounds (6 checks), config validation (5), new-container
iteration adoption (4), unlock independence from config changes (2),
change-password iteration adoption with chunk-size preservation (7),
and a bench-mode smoke test via the trusted CLI mode (7 including
recommended-default bounds check).

**Validation: 532/532 checks passed in Debug|x64 and Release|x64**
(501 pre-existing + 31 new; Smart App Control may temporarily block
the freshly rebuilt Debug binary until it is executed once directly).

## Module 14 — what was built

Secure deletion and artifact hygiene, per the contract now documented in
`Security.md`. Code:

- `filesystem/secure_delete.{c,h}` — `FileSystem_SecureDeleteFile`
  (clear READONLY → exclusive write-through open → one zero pass over
  the exact length → flush → unlink; fails closed leaving the file
  intact) and `FileSystem_VolumeDefeatsOverwrite` (true for ReFS/Dev
  Drive volumes only).
- `src/app_service.{c,h}` — all destructive tree walks route regular
  files through the wipe primitive (`DeleteTreeSecure`; reparse points
  still removed as links); `--delete-original` refuses on copy-on-write
  volumes AFTER verification but BEFORE touching any original;
  unlock rollback wipes its staging tree; change-password stages each
  decrypted entry through an exclusively created, CSPRNG-named,
  always-wiped `.part-XXXXXXXX.tmp` beside the container; both unlock
  and change-password sweep crash-orphaned artifacts (exact-shape +
  non-reparse + one-hour age gated) before starting.
- `src/main.c`, `ui/FolderLockerGui.c` — disclosure strings and the new
  refusal path surfaced to users (exit 11 / FILESYSTEM, distinct
  message).
- `tests/test_security.c` (+ wiring in `test_runner.h`/`test_main.c`)
  and three new end-to-end tests in `test_e2e.c`.

**Validation: 501/501 checks passed in Debug|x64 and Release|x64**
(up from the 404-check baseline before this module).

### Two build gotchas hit and fixed this module

1. **`wchar_t` is not a keyword in MSVC C mode until some CRT header
   defines it.** A header that uses `wchar_t*` in declarations and may
   be included *before* `<windows.h>` (as `secure_delete.h` is, by its
   own `.c`) must include `<wchar.h>` itself. Symptom when it doesn't:
   `warning C4431`/`error C2220` cascades pointing at perfectly normal
   declarations. Existing headers got away with it only because every
   consumer happened to include Windows or CRT headers first.
2. **There is no `FS_ERR_IO`** in `filesystem_types.h`; generic Win32-
   level failures map to `FS_ERR_WINAPI` (with a logged GetLastError),
   matching how `traverse.c` and `path_utils.c` already behave.

### The subtle bug worth remembering: `"wxb"` is write-only

The change-password restage initially opened its plaintext temp with
`_wfopen_s(..., L"wxb")`. MSVC accepts the string, honors the `'x'`
exclusive-create semantics, and returns `EEXIST` on collision — but the
stream is WRITE-ONLY, so the later read-back inside
`ContainerWriter_AddFile` failed with `ferror` set and surfaced as
`CONTAINER_ERR_IO`... only on the first entry large enough to matter,
because the loop stops at the first failure. `tmpfile_s` (the previous
approach) opens `"wb+"`; the correct named-file equivalent is
`"wb+x"` — verified empirically to give exclusive create, binary mode,
read/write access, and errno `EEXIST` on collision. Diagnosed by adding
step-level `LOG_ERROR`s inside the helper rather than by inspection;
kept those logs permanently since they name the failing stage.

### Known limitations / tracked improvements

- **Deletion is best effort by contract, not a guarantee** — flash wear
  leveling, snapshots, and journals are outside our reach; the ReFS
  refusal gate covers the one volume family where overwrite is provably
  useless. See `Security.md` for the full non-claims list.
- **The writer's internal `tmpfile_s` stream remains a disclosed
  plaintext window** during lock/change operations (ciphertext only for
  lock; decrypted entries pass through it only insofar as the writer
  stages chunk bytes — change-password no longer routes whole plaintext
  files through CRT temps).
- **Sweeps are best-effort cleanup, not prevention**: a hard crash can
  still leave a wipeable artifact behind for up to an hour (the age
  gate exists to protect concurrent operations).

## Module 16 — what was built

Release hardening, versioning, and packaging:

**Versioning:**
- `include/version.h` — single authoritative version definition
  (`FL_VERSION_MAJOR/MINOR/PATCH/BUILD`, `FL_VERSION_STRING`,
  `FL_COPYRIGHT`). All version references derive from here.
- `src/FolderLocker.rc` and `ui/FolderLockerGui.rc` — Windows
  VERSIONINFO resources embedded in both executables. The binaries now
  carry version 1.0.0 in their PE metadata (visible via
  right-click → Properties → Details).
- CLI `--version` flag and version display in `--help` output
  (`src/main.c`).
- GUI window title includes the version string (`ui/FolderLockerGui.c`).

**Release configuration fix:**
- `ui/FolderLockerGui.vcxproj` was missing Release|x64-specific
  optimization settings (MaxSpeed, FunctionLevelLinking,
  IntrinsicFunctions, COMDAT folding, OptimizeReferences). All other
  projects already had these. Added the Release ItemDefinitionGroup with
  matching settings.

**Portable release packaging:**
- Release package is a self-contained directory with all runtime
  dependencies — runs from any location without source/build paths.
- Only production binaries shipped: FolderLocker.exe, FolderLockerGui.exe,
  libcrypto-3-x64.dll, configuration example, documentation.
- No test executables, static libraries, PDB files, source code, or
  development artifacts in the package.

**Documentation:**
- README.md updated to v1.0.0 status, added version information section
  and runtime requirements section.
- Architecture.md updated with Module 16 completion.
- Security.md already comprehensive; status line updated.

**Validation:**
- 532/532 tests passed in both Debug|x64 and Release|x64.
- All 19 clean-machine smoke tests passed from the release package
  directory (see Phase 12 validation).
- Release package verified to be fully portable.

## Roadmap

See `Architecture.md`'s status table for the module-by-module plan.
Module 6 adds the stateful container pipeline: it stages file bytes,
encrypts the TOC and payload in chunks, writes the final header, and
atomically publishes the completed container. Folder traversal and password
prompting are still not wired into the application; that is the next
orchestration milestone.

Module 9 adds `config/config.c`: optional `folderlocker.conf` values are
validated before use. The file is resolved relative to the process working
directory; missing files use the existing defaults. Container unlock never
consults current configuration for cryptographic or chunk parameters because
those values are stored in each container header.
