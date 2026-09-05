# Security

## Threat model

**What this tool protects against:** a USB drive or folder that is lost,
stolen, or accessed by someone else while the computer is off / the
drive is unmounted. Without the correct password, the contents of a
locked container should be computationally infeasible to recover.

The guarantees actually delivered fall into three tiers. Everything in
the first two tiers is enforced by code that exists today and is covered
  by the automated test suite (`FolderLockerTests.exe`, 532 checks per
  configuration as of Module 15).

### Protected (enforced, tested)

- **Confidentiality at rest against an offline attacker.** All payload
  and TOC bytes are AES-256-GCM ciphertext under keys derived from the
  password via PBKDF2-HMAC-SHA256 + HKDF. An attacker holding the drive
  but not the password sees only ciphertext, salts, iteration counts,
  and chunk framing.
- **Tamper detection.** Every chunk carries a GCM tag binding its index
  and total count as AAD; the whole payload is re-authenticated before
  any operation reports success. A flipped byte anywhere fails closed.
- **No partial restores presented as success.** Unlock extracts into a
  CSPRNG-named staging directory beside the destination and only renames
  it into place after every entry has decrypted and authenticated. Any
  earlier failure deletes the staging tree and leaves the destination
  untouched (transactional restore).
- **No silent replacement of the container.** Lock publishes its output
  atomically only after reopening and fully verifying it; change-password
  rebuilds into a sibling `.new` file, verifies it under the NEW keys,
  and only then swaps it over the original. On any refusal path the
  previous container remains byte-identical.
- **Reparse points are never followed** during traversal, so a planted
  symlink/junction cannot cause data outside the folder to be read,
  encrypted, or deleted.
- **Duplicate-lock protection:** an existing container at the requested
  output path is never overwritten by a lock.

### Partially protected (best effort, honestly disclosed)

These are implemented but cannot be made absolute; each is disclosed to
the user in the CLI usage text and GUI labels rather than implied away.

- **Deletion of the original folder under `--delete-original`.** Files
  are overwritten once with zeros (written through to media) before the
  filesystem entry is unlinked. See the next section for exactly what
  this does and does not achieve, and when the tool refuses outright.
- **Plaintext lifetime during use.** Decryption necessarily produces
  plaintext in memory and in file caches. FolderLocker minimizes the
  on-disk plaintext window (see "Plaintext windows" below) but cannot
  eliminate it.
- **Crash-orphaned artifacts.** If the process dies mid-operation,
  pattern-gated sweeps remove leftover staging trees and change-password
  temporaries on later runs — but anything already written to disk
  existed in the meantime.

### Out of scope (not defended, by design)

- **A compromised host machine** (keylogger, clipboard monitor, or other
  malware present while the password is typed or the folder is
  unlocked). Encryption at rest cannot defend against compromise at the
  moment of use.
- **Forensic recovery of data that existed on the drive *before* it was
  locked**, especially on flash media. See "Secure deletion" below.
- **A weak or reused password.** The strongest KDF in the world does not
  help if the password itself is guessable.
- **Cold boot / memory forensics** against a machine currently running
  with the folder unlocked.
- **OS-level leakage channels outside the process's control:** the
  paging file, hibernation file, crash dumps, and the filesystem cache's
  write-behind queue may transiently hold plaintext or key material.
  FolderLocker uses `VirtualLock` on key material where practical and
  flushes/wipes its own files promptly, but these system-wide stores are
  not controllable from user mode.

This threat model is restated in the README, in the CLI usage text, and
in the GUI status strings, so users don't overestimate what the tool
provides.

## Cryptographic decisions

- **AES-256-GCM** for all payload/TOC encryption — authenticated
  encryption, so tampering is detected rather than silently producing
  corrupted plaintext. Implemented via OpenSSL's EVP API; no custom
  cryptographic code.
- **PBKDF2-HMAC-SHA256** for password-based key derivation, chosen over
  Argon2id specifically to avoid a libsodium dependency (project
  decision, module 0). The default iteration count for new containers is
  2,000,000, chosen by benchmarking the production derivation path
  (`Kdf_DeriveMasterKey` in `crypto/kdf.c`) on representative hardware
  and selecting the ladder rung closest to a 500 ms median.  Existing
  containers always use the iteration count stored in their own header
  and are unaffected by changes to the compiled default.  Iteration
  counts are clamped to `[FL_PBKDF2_MIN_ITERATIONS,
  FL_PBKDF2_MAX_ITERATIONS]` (currently 10,000..100,000,000) at both
  configuration time and container-load time to prevent denial-of-service
  via attacker-crafted headers.  See "Iteration policy" below.
- **Random salt per container**, generated via `RAND_bytes`.
- **Random 96-bit nonce per chunk**, generated via `RAND_bytes`. Nonce
  reuse under the same key is catastrophic for GCM (breaks both
  confidentiality and authenticity) — this is the single most important
  invariant the crypto module must enforce and the first thing its
  tests will check.
- **Key separation via HKDF.** The PBKDF2 output is never used directly
  as an encryption key; it's expanded via HKDF into independent subkeys
  for password verification, TOC encryption, and payload encryption.
- **Password verification is cryptographically separate from key
  derivation for encryption** — the check "is this the right password"
  must not leak information usable to derive the actual payload key
  faster than brute force would allow.

## Secure deletion (implemented contract)

FolderLocker's deletion primitive (`filesystem/secure_delete.c`) does
exactly this and claims exactly this, no more:

1. clears the READONLY attribute if set;
2. opens the file exclusively (`GENERIC_WRITE`, no sharing) with
   `FILE_FLAG_WRITE_THROUGH`;
3. overwrites the exact current file length once with zeros;
4. flushes the handle to the media (`FlushFileBuffers`);
5. unlinks the file (`DeleteFileW`).

**The claim:** after step 5, the filesystem-visible copy of the data has
been overwritten with zeros before the name was removed.

**The non-claims.** This is best effort. It is NOT a guarantee of
physical erasure:

- **Flash/SSD wear leveling** means an overwrite at the logical sector
  may leave every original physical cell intact; recovery from such
  media cannot be ruled out.
- **Copy-on-write filesystems** (ReFS, Dev Drives) never rewrite the
  original blocks at all — see the refusal rule below.
- **Volume shadow copies / snapshots**, **file-system journals**, and
  **third-party filter drivers** may retain independent copies outside
  this tool's reach.
- One overwrite pass is deliberate: multi-pass patterns are theater on
  modern media and are not claimed to help.

Because of the first two points, `--delete-original` is **refused
outright** when the destination container's volume reports itself as
ReFS (`FileSystem_VolumeDefeatsOverwrite`, detected via
`GetVolumeInformationW`). On those volumes an overwrite is security
theater — rewriting a file's logical extent leaves all original blocks
at rest — so the tool fails closed with a clear message, keeps the
container it just built and verified, and leaves the original folder
untouched (exit code `11`, FILESYSTEM). Unrecognized volume types,
including NTFS/exFAT/FAT32, proceed as documented best effort.

**Fail-closed semantics:** any failure between steps 2–4 (sharing
violation, write error, flush error) leaves the file in place and is
reported as an error. A partially overwritten file that still exists is
strictly better than an un-wiped delete reported as success. This
property is directly tested: a second handle holding the victim open
blocks the wipe, and the test asserts both the failure report AND the
byte-intact survival of the file.

### Where each destructive path stands

| Path | What gets deleted | How |
|---|---|---|
| Lock with `--delete-original` (after verify) | The user's original plaintext files | Zero-pass wipe + unlink |
| Unlock rollback (any post-staging failure) | The CSPRNG-named staging tree | Zero-pass wipe + unlink for files; directories removed by name |
| Change-password per-entry staging | Decrypted entry temp beside the container | Zero-pass wipe + unlink on EVERY exit path |
| Change-password `.new` rebuild | Ciphertext only | Plain delete (never contains plaintext) |
| Writer abort `.tmp` staging | Ciphertext only | Plain delete |

## Plaintext windows

- **Unlock** writes decrypted entries into the staging directory; they
  become visible under their real names only at the final atomic rename.
  A failed unlock wipes the staged files rather than plain-deleting them.
- **Change-password** decrypts each entry into an exclusively created,
  CSPRNG-named `<container>.part-XXXXXXXX.tmp` file beside the container
  (an attacker can neither pre-create nor predict the name), restages it
  into the new container, and wipes the temp on every exit path,
  success or failure. The rebuilt `.new` container holds ciphertext
  throughout.
- **Residual windows that remain, honestly:** the CRT's internal
  `tmpfile_s` stream used by the container writer while chunks are being
  staged lives in `%TEMP%` for the duration of lock/change operations;
  freed heap may retain plaintext until reused; OS caches are discussed
  above. Closing these further is future work, not a solved problem.

## Orphaned-artifact hygiene

If the process dies mid-operation, three artifact shapes can survive:
`.fldlstage-<16 hex>` staging directories (may contain plaintext),
`<container>.new` rebuilds (ciphertext), and
`<container>.part-<8 hex>.tmp` temps (plaintext). Every unlock and
change-password run first sweeps for artifacts matching these exact
shapes that have been untouched for more than one hour, in the relevant
parent directory only. The age gate means a concurrent operation's live
artifacts can never match; the shape gate (exact prefix, exact hex
length, reparse-point exclusion) means look-alike names a user might
create are never touched. Removal failures are logged, never fatal.
Plaintext-bearing shapes are wiped via the secure-delete primitive;
ciphertext-only shapes are plain-deleted.

## Memory hygiene

Key material, derived subkeys, and password buffers must be zeroed
after use with `OPENSSL_cleanse` (which resists compiler
dead-store-elimination, unlike a naive loop or `memset`), and where
practical, allocated with `VirtualLock` to reduce the window in which
they could be paged to disk.

## Logging

The logging module (module 1, this round) enforces by convention —
documented in `logging/logger.h` — that no secret material (passwords,
keys, IVs, salts) is ever passed to a log call. Future code review
should treat any such logging call as a bug, not a debugging
convenience.

## Status

**Module 2 (crypto) is implemented and validated.** Concretely:

- AES-256-GCM encrypt/decrypt implemented via OpenSSL's EVP API
  (`crypto/aes_gcm.c`). Tamper detection is explicitly tested: a
  flipped tag byte, a flipped ciphertext byte, and a flipped AAD byte
  are each independently confirmed to be rejected with
  `CRYPTO_ERR_AUTH_FAILED`, and the output buffer is confirmed to be
  zeroed on that path rather than left holding unauthenticated
  plaintext.
- PBKDF2-HMAC-SHA256 implemented via OpenSSL (`crypto/kdf.c`). The
  production iteration count is 2,000,000 (chosen by benchmarking on
  Ryzen 7 5700U, Release build; see "Iteration policy" below). A
  standalone and CLI-embedded benchmark tool measures the actual
  production path and recommends a value.
- HKDF-SHA256 (expand-only) subkey derivation implemented via OpenSSL's
  `EVP_KDF` API. Domain separation (different `info` strings producing
  unrelated subkeys) is explicitly tested, not just assumed.
- All known-answer test vectors were generated independently in Python
  (via the OpenSSL-backed `cryptography` library) *before* being
  transcribed into the C test suite, and the actual C implementation
  was compiled and executed against real OpenSSL to confirm it
  reproduces them exactly, rather than relying on code review alone.
  See `DeveloperNotes.md` for the full methodology.
- Info-string convention established: `"FolderLocker-v1-<purpose>"`
  (e.g. `-verify`, `-payload`, and a TOC-specific one to be added when
  the container module needs it). The `v1` lets the format evolve later
  without silently colliding with an older scheme.

Module 3+ will add concrete container header layout, final PBKDF2
iteration count, and container-format versioning details here as
they're built.

## Module 3 (password) outcomes

- **Constant-time comparison.** `PasswordVerifier_Check` compares the
  candidate password's derived "verify" subkey against the stored one
  using OpenSSL's `CRYPTO_memcmp`, not `memcmp`/`strcmp`. Comparing
  secret-derived material with a short-circuiting comparison is a
  textbook timing side channel; constant-time comparison costs nothing
  extra here and removes the question entirely.
- **Master key never leaves the derivation function.** Both
  `PasswordVerifier_Create` and `PasswordVerifier_Check` derive a
  temporary master key internally (via `Kdf_DeriveMasterKey`), use it
  once to derive the "verify" subkey, and zero it with `SecureMem_Zero`
  before returning -- it is never copied out to a caller.
- **Password strength policy: length over composition.** The password
  module enforces a minimum length (`FL_PASSWORD_MIN_LEN`, currently 8)
  and rejects a short list of catastrophically common passwords, but
  does not force uppercase/digit/symbol composition rules. This follows
  current NIST SP 800-63B guidance, which found composition rules push
  people toward predictable patterns rather than genuinely stronger
  passwords. The common-password list is intentionally small (no
  network dependency); a real compromised-password check is a
  reasonable future improvement, not a requirement met here.
- **No visual feedback during password entry.** `Password_PromptHidden`
  disables console echo entirely (no `*` masking) rather than drawing
  a placeholder character per keystroke. This was a deliberate
  simplicity/robustness tradeoff -- see `prompt.h` for the alternative
  considered and why it was set aside for now.
- **Password buffers are the caller's responsibility to zero.**
  `Password_PromptHidden`/`Password_PromptWithConfirmation` fill a
  caller-owned buffer and return; they cannot zero it themselves since
  the caller still needs the contents. Every future caller (starting
  with the container module) must call `SecureMem_Zero` on that buffer
  once it's done deriving keys from it -- this is a contract documented
  in `prompt.h`, not something enforced by the type system.

## Module 4 (filesystem) outcomes

- **Reparse points (symlinks/junctions) are never followed during
  recursion.** This is a real directory-traversal/symlink-escape
  mitigation, not a formality: a symlink planted inside a folder being
  locked could otherwise cause files well outside that folder to be
  silently read, encrypted, or (once the container module can delete
  originals) deleted -- and a cyclic junction could cause infinite
  recursion. Every reparse point encountered while walking a directory
  is logged and counted as skipped, never opened or recursed into. The
  root path the user explicitly points the tool at is exempt from this
  policy (their deliberate choice); only links discovered incidentally
  during traversal are refused.
- **Long paths handled via the `\\?\` extended-length prefix, not the
  system-wide "Enable Long Paths" policy.** The latter is a machine-
  level opt-in outside this application's control; the former works
  unconditionally on any Windows 10/11 install, so a locked folder
  isn't quietly broken by a system setting neither this app nor the
  user necessarily controls.
- **Unicode handled via explicit wide (`W`-suffixed) Win32 APIs**
  throughout, not the narrow/ANSI equivalents -- filenames containing
  characters outside the current ANSI code page (including characters
  requiring UTF-16 surrogate pairs, like many emoji) are handled
  correctly rather than silently mangled.
- **UNC paths (`\\server\share\...`) are explicitly rejected, not
  silently mishandled.** They need a different extended-length prefix
  form (`\\?\UNC\...`) that isn't implemented yet; `path_utils.c`
  detects this case and returns `FS_ERR_UNSUPPORTED_PATH` rather than
  producing a subtly wrong path. See `DeveloperNotes.md`.
- **A caught-during-review bug worth recording:** an early version of
  `FileSystem_TraverseFolder`'s "is this directory empty?" check could
  not distinguish a genuinely empty directory from one that failed to
  enumerate at all (e.g. a permissions problem, or a rare
  time-of-check-to-time-of-use race) -- both returned the same "zero
  items" signal, which would have caused a directory that failed to
  read from being silently treated as empty rather than as an error.
  Fixed before this module shipped by tracking the skip counter's delta
  across each recursive call to disambiguate the two cases. Not
  something the test suite forced us to find (no test triggers this
  particular race) -- caught by re-reading the return-value contract
  carefully, which is exactly the kind of review this sandbox's
  inability to compile-check this module made more important, not less.

## Module 14 (secure deletion & artifact hygiene) outcomes

The contracts described above are implemented and enforced by:

- `filesystem/secure_delete.{c,h}` — the wipe primitive and the ReFS
  volume gate. The header's comment block IS the contract; the code is
  deliberately small (no multi-pass theater, no free-space scrubbing).
- `src/app_service.c` — `DeleteTreeSecure` (every destructive tree walk
  routes regular files through the wipe primitive; reparse points are
  still removed as links, never opened), the post-verification ReFS gate
  on `--delete-original`, both unlock rollback sites now wiping instead
  of plain-deleting, the per-entry wiped temp in change-password, and
  the two age-gated sweep entry points.
- `src/main.c` / `ui/FolderLockerGui.c` — user-facing disclosure: usage
  text states recovery from flash/SSD "cannot be ruled out"; a refused
  delete-original explains the copy-on-write refusal; the GUI checkbox
  says "overwrite is best effort".

Test coverage added this module (`tests/test_security.c`, plus three
end-to-end tests in `tests/test_e2e.c`):

- Wipe basics (1 MiB pattern file, zero-length file, missing path,
  directory rejection) and **fail-closed proof**: a blocking handle
  causes a reported failure AND byte-intact survival of the victim.
- Read-only victims are handled (attribute cleared, then wiped).
- Volume-gate consistency against `GetVolumeInformationW` ground truth.
- Sweep gating: stale artifacts removed (including their plaintext),
  fresh ones untouched, malformed look-alikes (wrong length, non-hex,
  wrong suffix), other containers' artifacts, and users' own unrelated
  directories all ignored; cross-container scope isolation verified.
- Real-process rollback: a genuinely truncated container fails unlock
  with exit 10 and leaves ZERO staging trees; a flipped payload byte
  refuses change-password with the tampered container byte-identical
  and no `.new`/`.part-*` leftovers anywhere.
- Log hygiene: a marker password locked into a container appears
  NOWHERE in any suite log afterward.
- End-to-end disclosure checks: usage text and successful
  `--delete-original` runs contain the honest wording.

## Iteration policy (Module 15)

FolderLocker uses PBKDF2-HMAC-SHA256 for password-based key derivation.
The iteration count determines how much CPU work one derivation requires,
which directly trades off cracking resistance against unlock latency.

### Default for new containers

The compiled default is **2,000,000 iterations** (`FL_PBKDF2_DEFAULT_ITERATIONS`
in `crypto/crypto_types.h`), producing a median derivation time of
approximately **450–550 ms** on the reference development machine
(Ryzen 7 5700U, 16 logical processors, Windows 10.0 build 26200,
Release build).  This value was chosen by running the benchmark tool
against the full documented ladder and selecting the rung closest to
the 500 ms target window.

### Existing containers

Every container stores its own iteration count in the header
(`header.iterations`).  Unlock always uses the **stored** count,
never the compiled default.  Changing `FL_PBKDF2_DEFAULT_ITERATIONS`
affects only newly created containers; existing containers are
completely unaffected.

### Measurement and recommendation

The benchmark tool (`FolderLocker kdf-bench` or the standalone
`FolderLockerKdfBench.exe`) measures the production derivation path
(`Kdf_DeriveMasterKey`, which calls OpenSSL's `PKCS5_PBKDF2_HMAC`
with `EVP_sha256()`) on the current machine and recommends a ladder
rung.  The full ladder is:

```
100,000  200,000  400,000  600,000  800,000
1,000,000  1,250,000  1,500,000  2,000,000
```

Typical results on the reference machine (Release build):

| Iterations | Median time |
|------------|-------------|
| 100,000    | 22.8 ms     |
| 200,000    | 45.2 ms     |
| 400,000    | 90.7 ms     |
| 600,000    | 136.1 ms    |
| 800,000    | 181.0 ms    |
| 1,000,000  | 227.0 ms    |
| 1,250,000  | 284.6 ms    |
| 1,500,000  | 342.4 ms    |
| 2,000,000  | 454.2 ms    |

The recommendation is hardware-specific: re-run the benchmark on
representative deployment hardware before changing the compiled
default.

### Bounds and denial-of-service prevention

Iteration counts are bounded to `[FL_PBKDF2_MIN_ITERATIONS,
FL_PBKDF2_MAX_ITERATIONS]` = `[10,000, 100,000,000]` at three layers:

1. **Configuration validation** (`config.c`): `Config_Validate()`
   rejects values outside the range.
2. **Container-load validation** (`container_format.c`):
   `ContainerFormat_ValidateHeader()` rejects headers with iteration
   counts outside the range.  This is the critical DoS fix: without
   it, an attacker who can supply a crafted container header could set
   `iterations` to `UINT32_MAX` (~4.29 billion rounds), causing the
   victim's machine to burn unbounded CPU for hours during a single
   unlock attempt.
3. **Benchmark clamp**: the tool's recommendation is always clamped
   into the valid range.

The 100,000,000 ceiling is intentionally well above any reasonable
recommendation (~2 million) while being finite and predictable enough
that even the worst-case header cannot produce more than a few minutes
of derivation time on modest hardware.

### Compat guarantees

- New containers always use the compiled default from
  `FL_PBKDF2_DEFAULT_ITERATIONS`.
- Unlock always reads the header's stored iteration count.
- Change-password adopts the current config's iteration count for the
  new verifier (stored in the rebuilt header), while preserving the
  chunk size.
- Config override: users can set `pbkdf2_iterations=<N>` in
  `folderlocker.conf` to control what iteration count newly locked
  containers use.
