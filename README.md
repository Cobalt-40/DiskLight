# DiskLight

**Safe, offline, reversible disk cleaner for Windows** — written in **100% pure C** (C17) directly against the native **Win32 API**.

> **Status:** `v0.1 beta` · **License:** MIT (`Cobalt-40`) · **Target:** 64-bit Windows 10 & 11
>
> *Note: DiskLight is an open-source disk cleaner and is **not** affiliated with the `DiskLight.NET` tray activity monitor.*

---

## Why DiskLight?
- **Tiny & dependency-free:** ~250 KB native executable, ~15 MB RAM. No C++, no .NET, no Electron, no Qt/GTK, no installer bloat.
- **Strictly offline (zero telemetry, zero update checks):** networking libraries (`wininet`, `winhttp`, `ws2_32`) are **never linked** — verified automatically by `objdump` on every build and in CI.
- **Plain-English explanations:** every scan item explains what it is and whether it's safe. Windows-managed hogs (`WinSxS`, `hiberfil.sys`, `pagefile.sys`, `Windows.old`, WSL/Docker `.vhdx`) are read-only **Info** rows with a **[Copy command]** button instead of risky direct deletion.
- **Reversible by design:** nothing is permanently deleted from Light, Deep, or Custom modes. Selected items move to a **per-drive, plain, browsable Quarantine folder** with an atomic UTF-8 Undo manifest. Moving items frees **0 GB until you delete them inside Quarantine** — and DiskLight shows that math honestly.

---

## Safety First
> **Always back up important data before cleaning any PC.** `v0.1 beta` ships **unsigned** until open-source code signing is accepted.

Built-in safeguards:
- Launches without UAC (`asInvoker`). Click **Restart as Admin** only if you want system caches (`Windows\Temp`, `SoftwareDistribution\Download`, `Windows\Minidump`) or NTFS MFT inspection.
- **Hard deny-list inside the move engine itself** (never only in the scanner): blocks drive roots, `Windows` (except narrow children of the 3 safe admin caches when elevated), `Program Files`, `ProgramData`, other Windows user accounts, `.ssh`/`.gnupg`/credentials, browser logins/cookies/history/bookmarks/`IndexedDB`/`Service Worker`, and Quarantine metadata.
- **Skips OneDrive / cloud folders, USB/external drives, network shares, reparse points, and cloud placeholders** so synced or backup files aren't accidentally removed.
- **Never auto-kills running apps:** detects Chrome, Edge, Firefox, Brave, Opera, Vivaldi, Discord, Steam, Spotify, Teams, and Slack, marks active caches `In use`, and lets you click **Re-check** after closing them.
- **Long-path & Unicode safe:** `\\?\` extended paths work even when Windows `LongPathsEnabled` is `0`.
- **Byte-verified Duplicate Finder:** personal folders only (`Downloads`, `Documents`, `Desktop`, `Videos`, `Pictures`, `Music`), skips hard links, `.git`, `node_modules`, and 0-byte files. Pipeline: exact size → partial 64 KB SHA-256 → full SHA-256 → chunked `memcmp`. Always keeps at least 1 copy unchecked.

---

## Modes & Storage
- **Light Clean:** safest junk only (user `%TEMP%`, closed browser & app caches, crash dumps, plus safe system caches when elevated). Pre-checked.
- **Deep Clean:** adds old installers (`30+ days`), large old files (`100+ MB`, `90+ days`), byte-verified duplicates, and read-only Windows-managed Info rows. Unchecked by default.
- **Custom:** pick exact categories (starts all unchecked).
- **Standard storage:** `%LOCALAPPDATA%\DiskLight` (and `<Drive>:\.DiskLight-Quarantine` on other internal drives so moves stay instant same-drive renames).
- **Portable mode:** create an empty `portable.txt` (or place `DiskLight.ini`) next to `DiskLight.exe`. Warns cleanly if the folder is read-only.

---

## Building From Source

### MinGW-w64 (primary)
```powershell
mingw32-make release    # stripped build/DiskLight.exe + DLL check
mingw32-make test       # runs all 4 headless unit test suites
```
Or simply run `build.bat mingw`.

### Visual Studio (MSVC, x64 Developer Command Prompt)
```bat
build.bat msvc
```

### Packaging
- **Portable `.zip`:** `powershell -ExecutionPolicy Bypass -File installer\package_portable.ps1`
- **Per-user Installer (Inno Setup 6):** `iscc installer\DiskLight.iss` (no admin password needed to install; adds Start Menu shortcut).

---

## Support & Issues
Support is provided via **GitHub Issues only** (no guaranteed response time):
https://github.com/Cobalt-40/DiskLight/issues

## Code Signing
See [docs/CODE_SIGNING.md](docs/CODE_SIGNING.md) for our SignPath Foundation open-source code signing policy.

## License
[MIT License](LICENSE) — Copyright (c) 2026 **Cobalt-40**.
