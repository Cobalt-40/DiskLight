# Code Signing Policy (SignPath Foundation)

Free code signing for **DiskLight** will be provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/), upon acceptance.

> **Current status:** `v0.1 beta` ships **unsigned** pending SignPath Foundation approval.

## Team & Roles
- **Committers and reviewers:** [Cobalt-40](https://github.com/Cobalt-40)
- **Approvers:** [Cobalt-40](https://github.com/Cobalt-40)
- All signed release binaries will be built exclusively from this public GitHub repository through automated GitHub Actions workflows (`.github/workflows/build.yml`). Local developer builds are never submitted for signing.

## Privacy Policy
DiskLight does **not** transfer any user information to other networked systems. Networking libraries (`wininet`, `winhttp`, `ws2_32`) are never linked, and this is verified automatically on every build via `objdump`.

- Zero telemetry, zero analytics, zero crash uploads, zero update checks.
- Support is provided via [GitHub Issues](https://github.com/Cobalt-40/DiskLight/issues) only.

## Build & Artifact Provenance
- **Source repository:** `https://github.com/Cobalt-40/DiskLight`
- **CI workflow:** `.github/workflows/build.yml` (runs on `windows-latest`, verifies zero forbidden DLL imports, runs all 4 headless unit test suites, and uploads the portable `.zip` + `SHA256SUMS.txt` artifact).
- **License:** MIT (`Cobalt-40`).

---

## Application Steps (For Maintainer)
1. Push this commit to GitHub so the policy link below is live.
2. Open **`https://signpath.org`** and click **Apply** (SignPath Foundation's free open-source portal — make sure **2FA/MFA** is enabled on your GitHub account first).
3. Copy-paste these values into the form:
   - **Project name:** `DiskLight`
   - **Repository URL:** `https://github.com/Cobalt-40/DiskLight`
   - **Homepage:** `https://cobalt-40.github.io/DiskLight/`
   - **License:** `MIT`
   - **Description:** `Safe, offline, reversible Windows disk cleaner written in 100% pure C (Win32 API) with zero network libraries.`
   - **Code signing policy URL:** `https://github.com/Cobalt-40/DiskLight/blob/main/docs/CODE_SIGNING.md`
   - **Build system:** `GitHub Actions (.github/workflows/build.yml)`
   - **Artifacts to sign:** `DiskLight.exe` and `DiskLight-*-win64-setup.exe`
4. SignPath verifies your identity **privately** (the public certificate only shows **SignPath Foundation**).
5. Once SignPath approves you, paste the project slug and signing policy slug here and we'll wire `signpath/github-action-submit-signing-request` directly into `.github/workflows/build.yml`.
