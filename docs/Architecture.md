# Architecture

## Design decision: container, not per-file encryption

Locking a folder replaces it with a single encrypted container file
(e.g. `MyFolder` → `MyFolder.flkr`). Unlocking reverses this and restores
the original folder tree. This was chosen over per-file in-place
encryption because it hides file count, individual file sizes, and
directory structure from anyone who has the drive but not the password.

The tradeoff we accepted: a container is a single blob, so correctness
of the "build it safely" path matters more than it would for per-file
encryption. This is addressed directly in the filesystem module (see
below) rather than left implicit.

## Module map

| Module | Responsibility |
|---|---|
| `crypto` | AES-256-GCM encrypt/decrypt (OpenSSL EVP API), CSPRNG (`RAND_bytes`), secure zeroing (`OPENSSL_cleanse`), HKDF-based subkey derivation. |
| `crypto` (kdf part) | PBKDF2-HMAC-SHA256 key derivation from the user's password, with a benchmarked iteration count. |
| `password` | Secure (no-echo) password entry (`prompt.c`), a minimum strength policy (`policy.c`), and a `PasswordVerifier` that checks a password without ever storing it or the master key it derives to (`verify.c`), including the password-change flow. |
| `container` | Container file format: header, verification block, encrypted table of contents (TOC), chunked encrypted payload. Builds a container from a folder tree; rebuilds a folder tree from a container. |
| `filesystem` | Recursive folder traversal with a visitor callback (`traverse.c`), Unicode/long-path handling via the `\\?\` extended-length prefix (`path_utils.c`), a deliberate policy of skipping (never following) reparse points encountered during recursion, and best-effort overwrite-before-delete primitives with a copy-on-write volume gate (`secure_delete.c`). Atomic container write/replace and folder-tree restoration are deferred to the container module, which needs concrete container-format context to implement and test meaningfully. |
| `ui` | CLI argument parsing, progress display. |
| `logging` | Structured, timestamped logs. **Never logs secret material** — see `logging/logger.h` for the enforced contract. |
| `config` | Non-secret settings (KDF iteration count, log level, format version). |
| `tests` | Known-answer crypto tests, roundtrip lock/unlock integration tests, fuzzed container-parsing tests. |

## Container payload design (planned for the container module)

- Payload is split into fixed-size chunks (currently planned: 4 MB) so
  large folders never need to be buffered fully in memory.
- Each chunk is encrypted independently with AES-256-GCM using its own
  random 96-bit nonce.
- Each chunk's index and total chunk count are bound in as GCM
  Additional Authenticated Data (AAD), so an attacker cannot reorder,
  truncate, or splice chunks without detection — GCM alone authenticates
  a chunk's *contents*, not its *position*, so this binding is required,
  not optional.
- The master key (from PBKDF2) is never used directly for encryption.
  HKDF splits it into separate subkeys for: password verification, TOC
  encryption, and payload encryption — so a weakness discovered in one
  use can't be leveraged against the others.

## Crash-safety design (planned)

The entire new container is built in a temporary file, fully flushed,
then every chunk is re-opened and authenticated (decrypted and
verified) before it is treated as valid. Only after this verification
passes is the temp file atomically renamed over the target, and only
after *that* is the original folder deleted. If the process is
interrupted at any point before verification succeeds, the user's
original folder is untouched.

## Project structure change in modules 2-4 (crypto, password, filesystem)

Each of the crypto, password, and filesystem modules is a separate
static library project (`FolderLockerCrypto.vcxproj`,
`FolderLockerPassword.vcxproj`, `FolderLockerFilesystem.vcxproj`), not
source files compiled directly into the main app — unlike `logging`,
which is still built as directly-included source in every consumer.
This lets the main app and the test suite link the exact same compiled
code for each, rather than duplicating compilation or (worse) drifting
into slightly different copies over time. `DeveloperNotes.md` notes
converting `logging` to the same pattern as a possible later cleanup.

Filesystem has no dependency on crypto or password (and vice versa) --
it's the one module so far with zero cross-module includes, which is
exactly what the module map's separation of concerns predicts.

There is no `ProjectReference` between any of the three static
libraries themselves -- only the final executable (`FolderLockerTests`
today, `FolderLocker` once it needs any of them) references them
directly. A static library only needs another library's *headers* to
compile, not its compiled `.lib`; resolving the actual symbols happens
once, at the final link step. See `DeveloperNotes.md` for more on this
choice.

The test suite itself also grew a small internal structure this round:
`tests/test_support.h` holds the shared `TEST_CHECK` macro and a couple
of comparison helpers so `test_crypto.c` and the new `test_password.c`
don't each redefine them, and `tests/test_main.c` is now the one shared
entry point that calls into each module's `RunXTests()` function
(declared in `tests/test_runner.h`) and reports one aggregate result.

Module 15 added a shared benchmark core (`tools/kdf_bench_core.{c,h}`)
compiled into both the standalone `FolderLockerKdfBench.exe` and the
main `FolderLocker.exe` (via the `kdf-bench` CLI subcommand).  Both
front-ends call the same `KdfBench_Run()` function so the measurement
can never drift between the two entry points.  This pattern—shared
implementation in `tools/`, thin CLI wrappers in `tools/` and
`src/main.c`—avoids code duplication while respecting Smart App
Control's reputation-based execution policy.

## Status

- [x] Module 1 — project skeleton, build system, logging
- [x] Module 2 — crypto module (AES-256-GCM, PBKDF2, HKDF subkey
      derivation, CSPRNG), validated against known-answer test vectors
- [x] Module 3 — password module (secure console entry, password
      strength policy, password verifier, password-change flow)
- [x] Module 4 — filesystem module (recursive traversal, Unicode/
      long-path handling, reparse-point safety, empty-directory
      reporting)
- [x] Module 5 — container format helpers (header, encrypted TOC, chunk records)
- [x] Module 6 — single-container build/verify pipeline
- [x] Module 7 — lock/unlock orchestration (basic CLI wiring)
- [x] Module 8 — password change (atomic container rebuild)
- [x] Module 9 — config file; input validation, duplicate protection,
      and progress stages
- [x] Module 10 — GUI
- [x] Modules 11–13 — test-suite expansion, transactional unlock
      staging, exit-code contract hardening (see DeveloperNotes.md)
- [x] Module 14 — secure deletion & artifact hygiene: best-effort
      overwrite-before-delete, ReFS refusal gate, wiped per-entry temps,
      age-gated sweeps for crash-orphaned artifacts, honest disclosure
      in CLI/GUI/docs (see Security.md)
- [x] Module 15 — benchmark-driven PBKDF2 iteration policy, DoS
      hardening on iteration bounds, bench tool (standalone + CLI mode),
      iteration-count compat guarantees (see Security.md)
- [x] Module 16 — release hardening: version info (v1.0.0, VERSIONINFO
      resources, --version flag), Release configuration fix for GUI,
      portable release packaging, documentation finalization
