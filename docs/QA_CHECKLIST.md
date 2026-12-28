# DiskLight `v0.1 beta` — Release & QA Checklist

> **Verified:** 2026-12-28 (`213/213` unit tests + `25/25` extra QA tests + live extracted portable `.zip` launch).
> Unchecked boxes require visual/interactive click checks, GitHub.com, or optional tools (`iscc`, Windows Sandbox).

## 1. Automated Checks
- [x] `mingw32-make release` succeeds with **0 warnings / 0 errors** (`249.5 KB` stripped `DiskLight.exe`).
- [x] `objdump` DLL check confirms **no** `wininet`, `winhttp`, `ws2_32`, `libgcc`, or `libwinpthread`.
- [x] All 4 headless test suites pass (**213/213**: `98` core + `46` scanner + `42` Quarantine + `27` Step 5).
- [x] `VersionInfo` metadata verified (`DiskLight`, `0.1 beta`, `Safe, offline, reversible disk cleaner`, `Cobalt-40`).
- [x] `dist/DiskLight-v0.1-beta-win64-portable.zip` (`124.7 KB`) & `.exe` match `dist/SHA256SUMS.txt`.
- [ ] GitHub Actions `mingw-w64` **and** `msvc` jobs pass green *(check the **Actions** tab on GitHub.com — `gh` CLI not installed locally)*.

## 2. Launch & Navigation
- [x] Launches cleanly from extracted `.zip` without UAC prompt (`asInvoker`, `15.8 MB` RAM, clean exit).
- [x] Internal drives enumerated accurately (`C:` `101 GB free`, `D:` `41.3 GB free`); USB/external & network shares excluded.
- [x] Clicking the top drive bar caption **or** bar switches cleanly between internal drives *(user confirmed live)*.
- [x] Running-app detector executes cleanly without auto-killing apps.
- [ ] Visual check: **Restart as Admin** triggers UAC, elevates cleanly, and **hides itself** once elevated.

## 3. Modes & Scanning
- [x] Live **Light Clean** scan verified read-only (`6 groups, 2.4 GB, 172 ms`).
- [x] Live **Deep Clean** scan verified read-only (`8 groups, 29,924 files, 187 ms` — `Safe=3.6 GB`, `Info=6.5 GB` `pagefile.sys` + `WinSxS`).
- [x] Real NTFS junction (`mklink /J`) skipped cleanly — decoy target never scanned.
- [x] Zero OneDrive/cloud files and zero other-user files returned in live Deep scan.
- [x] Redirected personal folders resolved via `SHGetKnownFolderPath`.
- [ ] Interactive check: **Custom** checkboxes start unchecked, `Start Custom Scan` disabled until 1 checked, **Cancel** (`Esc`) stops mid-scan.

## 4. Review, Preview & Duplicates
- [x] Duplicates 4-stage pipeline (`size -> partial 64 KB SHA-256 -> full SHA-256 -> memcmp`), hard link skip, diff-middle rejection, `.git`/`node_modules`/0-byte skip verified.
- [x] Keep-at-least-1 copy rule wired in `toggle_row_check` (code-verified).
- [ ] Interactive visual check: filter pills, `Ctrl+F` search, >250-file `… and N more` row, live right inspector, `[Copy command]`, **Preview** dialog, and duplicate keep-1 popup.

## 5. Quarantine & Undo
- [x] **>280-char long path** moved to Quarantine, saved to UTF-8 manifest, loaded back, and restored cleanly.
- [x] `C:` routes to `%LOCALAPPDATA%\DiskLight\Quarantine`; `D:` routes to `D:\.DiskLight-Quarantine` with `README.txt`.
- [x] Restoring over an existing file creates `name (restored).ext` without overwriting; missing parent dirs recreated.
- [x] `restore_last_batch` (`Ctrl+Z`) restores **only** the newest batch and leaves earlier batches intact.
- [x] Auto-delete `0` (**Never**) deletes nothing; positive `30d` prune (simulated `+31d` clock) deletes only expired items.
- [x] Tampered permanent delete outside Quarantine root is refused.
- [ ] Interactive check: Stage 3 honest `Emptying frees: X → Y` display, **Open in Explorer**, **Delete Selected** & **Empty All** confirmations.

## 6. Settings, Portable Mode & Clean-PC Test
- [x] Portable mode detection (`portable.txt`) and launch from extracted `.zip` verified (`15.6 MB` RAM).
- [x] Settings `Add...` / `Remove` exclude dedup & atomic INI save verified in unit tests.
- [ ] Visual check: Settings layout + `Open` button + `Add...` picker at 100% / 125% / 150% DPI.
- [ ] Compile & test Inno Setup installer (`iscc installer\DiskLight.iss` — Inno Setup 6 not installed yet) and test on a clean PC/VM (`WindowsSandbox` not installed on this PC).

## 7. Before Flipping Repo From Private → Public
- [x] Verified **all 4 Git commits** use `Cobalt-40` + `305769854+Cobalt-40@users.noreply.github.com` (zero personal name/email).
- [x] `README.md` clearly distinguishes from `DiskLight.NET` and notes unsigned status until **SignPath** acceptance.
- [ ] Quick trademark search for `DiskLight` in software utilities.
- [ ] Flip **Private → Public** and publish `v0.1-beta` GitHub Release with `.zip` + `SHA256SUMS.txt` (and setup `.exe` once built).
