# DiskLight `v0.1 beta` — Release & QA Checklist

## 1. Automated Checks
- [ ] `mingw32-make release` succeeds with **0 warnings / 0 errors**.
- [ ] `objdump` DLL check confirms **no** `wininet`, `winhttp`, `ws2_32`, `libgcc`, or `libwinpthread`.
- [ ] All 4 headless test suites pass (`test_core`, `test_scanner`, `test_quarantine`, `test_step5`).
- [ ] GitHub Actions `mingw-w64` **and** `msvc` jobs pass green.

## 2. Launch & Navigation
- [ ] Launches cleanly without UAC prompt (`asInvoker`).
- [ ] Clicking the top drive bar caption **or** bar switches cleanly between internal drives (`C:`, `D:`, ...).
- [ ] USB/external drives and network shares do **not** appear.
- [ ] Running apps banner lists open browsers/apps and updates on **Re-check**.
- [ ] **Restart as Admin** shows shield icon, elevates on click, and **hides itself** once elevated.

## 3. Modes & Scanning
- [ ] **Light Clean:** scans quickly, pre-checks only Safe items, marks running browsers `In use` (unchecked).
- [ ] **Deep Clean:** includes Old Installers (`30d+`), Large Old Files (`100 MB+`, `90d+`), Duplicates, and read-only Info rows — all unchecked by default.
- [ ] **Custom:** all checkboxes start **unchecked**; `Start Custom Scan` stays disabled until at least 1 is checked.
- [ ] Cancel (`Esc` or button) stops scanning cleanly without freezing.
- [ ] Redirected personal folders (e.g., `Downloads` on `D:`) are detected; OneDrive folders are skipped.

## 4. Review, Preview & Duplicates
- [ ] Filter pills (`All`, `Safe`, `Check`, `Info`, `Skipped`) and search box (`Ctrl+F`) filter live.
- [ ] Expanded groups >250 files show the `… and N more file(s)` notice row.
- [ ] Right inspector updates live on arrow keys, shows `Skipped: N` when applicable, and `[Copy command]` works for Info rows.
- [ ] **Preview** lists exact groups, counts, totals, and destination without moving any file.
- [ ] Duplicate group refuses checking the **last remaining copy** (at least 1 always kept).

## 5. Quarantine & Undo
- [ ] Moving items switches to **Stage 3 (Quarantine)** and shows honest `Emptying frees: X → Y` math.
- [ ] `C:` uses `%LOCALAPPDATA%\DiskLight\Quarantine`; `D:` uses `D:\.DiskLight-Quarantine` with `README.txt`.
- [ ] Files remain plain and browsable via **Open in Explorer**.
- [ ] Restoring a file when a new file already exists at the original path creates `name (restored).ext` without overwriting.
- [ ] `Ctrl+Z` restores the most recent batch.
- [ ] **Delete Selected** and **Empty All** require explicit confirmation (count + size + cannot be undone).
- [ ] **Auto-delete** defaults to **Never**.

## 6. Settings, Portable Mode & Windows Sandbox
- [ ] Settings fits cleanly with bottom margin around `Save` / `Cancel` at 100%, 125%, and 150% DPI.
- [ ] **Open** next to Storage location opens the right folder.
- [ ] **Add...** / **Remove** excluded folders persist after restart.
- [ ] Empty `portable.txt` next to `DiskLight.exe` activates Portable Mode (and warns cleanly in a read-only folder).
- [ ] Test portable `.zip` **and** Inno Setup `.exe` installer on a clean **Windows Sandbox** (confirm Start Menu search finds `DiskLight` and uninstall leaves Quarantine files safe).

## 7. Before Flipping Repo From Private → Public
- [ ] Check USPTO / informal trademark search for `DiskLight` in software utilities.
- [ ] Verify every Git commit uses `Cobalt-40` + noreply email (no personal email).
- [ ] Confirm `README.md` clearly distinguishes from `DiskLight.NET` and states unsigned status until **SignPath** acceptance.
- [ ] Publish `v0.1-beta` GitHub Release with `.zip`, setup `.exe` (once built with Inno Setup 6), and `SHA256SUMS.txt`.
