# FolderLocker

A secure folder-locking utility for Windows 10/11 that encrypts an entire
folder (including on USB flash drives) into a single authenticated,
password-protected container file, and can restore it back to a folder
on demand.

**Status: v1.0.2.** Project skeleton, build
system, logging, crypto, password, filesystem traversal, container-format
helpers, the stateful container writer/reader pipeline, lock/unlock/change-
password orchestration, config file, a GUI, secure-deletion hardening,
benchmark-driven PBKDF2 iteration policy, and a real percentage-driven
GUI progress bar with improved access-denied error reporting are in place
and validated by a
538-check automated suite in both Debug and Release. See
`DeveloperNotes.md` for module history.

## Architecture at a glance

- **Container-based**, not per-file encryption. Locking a folder replaces
  it with a single `.flkr` container file; unlocking restores the folder
  tree. See `Architecture.md` for the reasoning.
- **AES-256-GCM** (authenticated encryption) for all payload data, via
  OpenSSL. We never implement cryptographic primitives ourselves.
- **PBKDF2-HMAC-SHA256** for password-based key derivation, via OpenSSL.
- Full module breakdown: `Architecture.md`.
- Threat model and security decisions: `Security.md`.
- Build environment, conventions, module status: `DeveloperNotes.md`.

## Building

Requirements:
- Visual Studio 2022 (or later) with the "Desktop development with C++"
  workload, targeting Windows 10/11 SDK 10.0.
- [vcpkg](https://github.com/microsoft/vcpkg), with OpenSSL installed and
  integrated:
  ```
  git clone https://github.com/microsoft/vcpkg
  .\vcpkg\bootstrap-vcpkg.bat
  .\vcpkg\vcpkg install openssl:x64-windows
  .\vcpkg\vcpkg integrate install
  ```
  This makes OpenSSL's headers and import libraries available to every
  project in the solution automatically -- no manual include/lib path
  configuration needed. See `DeveloperNotes.md` if you'd rather point
  at a different OpenSSL install.

Build steps:
1. Open `FolderLocker.sln` in Visual Studio.
2. Select configuration `Debug` or `Release`, platform `x64`.
3. Build the solution (Ctrl+Shift+B) -- this builds all seven projects:
   `FolderLocker` (the app), `FolderLockerGui`, `FolderLockerCrypto`,
   `FolderLockerPassword`, `FolderLockerFilesystem`,
   `FolderLockerContainer` (the four static libraries), and
   `FolderLockerTests` (the combined test suite).
4. Run `build\<Configuration>\x64\FolderLockerTests.exe` and confirm all
   tests report `[PASS]` (22 crypto + 23 password + filesystem + container
   checks; the filesystem count can vary by one if the symlink sub-test is
   skipped).
5. Run `build\<Configuration>\x64\FolderLocker.exe`.

The application supports basic `lock` and `unlock` commands. It retains the
original folder by default; `lock` accepts the explicit `--delete-original`
option to delete it only after the completed container has been reopened and
every payload chunk authenticated. Deletion overwrites each original file
once with zeros (best effort) before removing it — recovery from flash or
SSD media cannot be ruled out, and on copy-on-write volumes such as ReFS or
Dev Drives the tool refuses `--delete-original` entirely rather than pretend
(see `Security.md`). It retains the container after unlocking, refuses to
lock when traversal skipped entries, and refuses to overwrite an existing
unlock destination.

Exit status `0` means success. Nonzero statuses are defined in
`src/exit_codes.h`: invalid arguments `2`, missing source/container `3`,
existing destination `5`, invalid extension `6`, path conflict `7`,
duplicate output `8`, authentication `9`, integrity failure `10`,
filesystem failure `11` (including a refused `--delete-original` on
copy-on-write volumes), configuration failure `12`, internal error `13`,
and weak password `14`.

The explicit output path is the association boundary for duplicate locking:
an existing requested `.flkr` output is rejected, while an unrelated nearby
`.flkr` file does not prevent a new lock.

The `change-password` command atomically rebuilds a container with a fresh
salt and password-derived key set after authenticating every existing
payload chunk.

Lock and unlock now validate canonical paths before prompting for a password
or opening a container. Operations print stage progress such as scanning,
encryption, verification, and restoration without inventing percentages.

Optional settings are read from `folderlocker.conf` in the program's working
directory. If the file is absent, safe defaults are used. The repository
contains a copyable reference at `config/folderlocker.conf.example`.

```text
pbkdf2_iterations=2000000
chunk_size=8388608
log_level=INFO
format_version=1
```

## Version information

This is **FolderLocker v1.0.1**. The version is embedded in:
- CLI: `FolderLocker --version` or visible in `--help` output.
- GUI: visible in the window title bar.
- Windows executables: VERSIONINFO resource (right-click → Properties →
  Details).

## Runtime requirements

- **Windows 10 or later** (x64).
- **Visual C++ Redistributable** (2015–2022, v143) must be installed on
  the target machine. This is pre-installed on most Windows 10/11
  systems; if not, download from Microsoft.
- `libcrypto-3-x64.dll` (OpenSSL 3.x) is included in the release
  package.

## Roadmap

See `DeveloperNotes.md` for the full module-by-module roadmap and current
status.
