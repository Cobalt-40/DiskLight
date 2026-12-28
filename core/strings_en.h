#ifndef DISKLIGHT_STRINGS_EN_H
#define DISKLIGHT_STRINGS_EN_H

/*
 * Centralized English UI and diagnostic strings for DiskLight.
 * All user-facing text lives here (or in .rc string tables later)
 * so translation stays a single-file swap.
 */

#define DL_STR_APP_NAME          L"DiskLight"
#define DL_STR_APP_VERSION       L"v0.1 beta"
#define DL_STR_COPYRIGHT         L"Copyright (c) 2026 Cobalt-40"
/* Tagline placeholder — finalize before Step 4 UI / Step 6 public docs. */
#define DL_STR_APP_TAGLINE       L"Safe, offline, reversible disk cleaner for Windows"

/* Safety deny-list reasons (plain English, shown in logs / inspector). */
#define DL_STR_SAFE_OK                  L"Allowed"
#define DL_STR_SAFE_EMPTY               L"Path is empty or invalid"
#define DL_STR_SAFE_NETWORK_OR_DEVICE   L"Network shares and raw device paths are never touched"
#define DL_STR_SAFE_DRIVE_ROOT          L"Drive root folders are protected"
#define DL_STR_SAFE_WINDOWS_SYSTEM      L"Windows system folders are protected"
#define DL_STR_SAFE_PROGRAM_FILES       L"Installed program folders are protected"
#define DL_STR_SAFE_PROGRAM_DATA        L"Shared application data (ProgramData) is protected"
#define DL_STR_SAFE_USER_ROOT           L"Your user profile folder itself is protected"
#define DL_STR_SAFE_OTHER_USER          L"Other Windows user accounts are never touched"
#define DL_STR_SAFE_CLOUD_SYNC          L"Cloud-synced folders (like OneDrive) are skipped so files aren't deleted from the cloud"
#define DL_STR_SAFE_SECRETS             L"Security keys and credential folders (.ssh, .gnupg, etc.) are protected"
#define DL_STR_SAFE_BROWSER_DATA        L"Browser logins, cookies, history, bookmarks, and site data are never touched"
#define DL_STR_SAFE_QUARANTINE_INTERNAL L"DiskLight Quarantine metadata is managed only inside Quarantine"
#define DL_STR_SAFE_CANON_FAILED        L"Could not safely resolve the full path"

/* Date labels */
#define DL_STR_DATE_UNKNOWN             L"Unknown date"
#define DL_STR_DATE_TODAY               L"Today"
#define DL_STR_DATE_YESTERDAY           L"Yesterday"

/* Category titles, plain-English descriptions, and safe info commands (Step 2) */
#define DL_STR_CAT_USER_TEMP_TITLE      L"User Temp Files"
#define DL_STR_CAT_USER_TEMP_DESC       L"Leftover temporary files created by apps and installers. Safe to clear; apps recreate what they need."

#define DL_STR_CAT_CRASH_DUMPS_TITLE    L"App Crash Dumps"
#define DL_STR_CAT_CRASH_DUMPS_DESC     L"Old diagnostic crash snapshots left behind after programs closed unexpectedly. Safe to clear unless you are actively debugging a crash."

#define DL_STR_CAT_THUMBS_TITLE         L"Thumbnail & Icon Cache"
#define DL_STR_CAT_THUMBS_DESC          L"Saved preview pictures Windows uses to draw folders faster. Windows rebuilds them automatically when needed."

#define DL_STR_CAT_BROWSER_TITLE_FMT    L"%ls Cache"
#define DL_STR_CAT_BROWSER_IN_USE_FMT   L"%ls (in use)"
#define DL_STR_CAT_BROWSER_DESC         L"Cached images, scripts, and GPU shaders. Logins, cookies, history, bookmarks, extensions, and site data are never touched."
#define DL_STR_CAT_BROWSER_IN_USE_DESC  L"This browser is currently running, so its cache is locked. Close it and click Re-check to unlock this space."

#define DL_STR_CAT_APP_CACHE_TITLE_FMT  L"%ls Cache"
#define DL_STR_CAT_APP_CACHE_IN_USE_FMT L"%ls (in use)"
#define DL_STR_CAT_APP_CACHE_DESC       L"Cached media and web view files inside this app. Your account, settings, and chats are never touched."
#define DL_STR_CAT_APP_CACHE_IN_USE_DESC L"This app is currently running, so its cache is locked. Close it and click Re-check to unlock this space."

#define DL_STR_CAT_INSTALLERS_TITLE     L"Old Installers (30d+)"
#define DL_STR_CAT_INSTALLERS_DESC      L"Setup files (.exe, .msi, .msix) sitting in your Downloads folder for 30+ days. Usually safe to remove once the app is installed — double-check before moving."

#define DL_STR_CAT_LARGE_OLD_TITLE      L"Large Old Files (100 MB+, 90d+)"
#define DL_STR_CAT_LARGE_OLD_DESC       L"Big files in your personal folders that haven't been modified in 90+ days. Always check these carefully before moving."

/* Read-only Windows-managed space hogs (Info rows — never deleted directly) */
#define DL_STR_INFO_HIBERFIL_TITLE      L"Hibernation (hiberfil.sys)"
#define DL_STR_INFO_HIBERFIL_DESC       L"Windows saves your open memory here for Hibernate and Fast Startup. DiskLight won't delete it directly — use the built-in Windows command below if you want to turn hibernation off."
#define DL_STR_INFO_HIBERFIL_CMD        L"powercfg /h off"

#define DL_STR_INFO_PAGEFILE_TITLE      L"Virtual Memory (pagefile.sys)"
#define DL_STR_INFO_PAGEFILE_DESC       L"Backup RAM managed automatically by Windows so apps don't crash when memory is tight. Read-only info — change it only in System Properties if you really know you need to."
#define DL_STR_INFO_PAGEFILE_CMD        L"SystemPropertiesPerformance.exe"

#define DL_STR_INFO_WINSXS_TITLE        L"Windows Component Store (WinSxS)"
#define DL_STR_INFO_WINSXS_DESC         L"Windows keeps older update components and hard-linked system files here for safety and rollbacks. Deleting files directly breaks Windows — use Microsoft's built-in DISM cleanup instead (requires Admin)."
#define DL_STR_INFO_WINSXS_CMD          L"DISM /Online /Cleanup-Image /StartComponentCleanup"

#define DL_STR_INFO_WINOLD_TITLE        L"Previous Windows (Windows.old)"
#define DL_STR_INFO_WINOLD_DESC         L"Leftover files from a recent Windows upgrade so you can roll back. Windows removes it automatically after 10 days, or you can clean it safely with Disk Cleanup (cleanmgr)."
#define DL_STR_INFO_WINOLD_CMD          L"cleanmgr"

#define DL_STR_INFO_WSL_DOCKER_TITLE    L"WSL / Docker Virtual Disks (ext4.vhdx)"
#define DL_STR_INFO_WSL_DOCKER_DESC     L"Virtual hard disks holding Linux/container data. Deleting them directly wipes your containers and Linux files. Prune unused data inside Docker or compact the disk safely with WSL tools."
#define DL_STR_INFO_WSL_DOCKER_CMD      L"wsl --shutdown"

/* Quarantine README & status strings (Step 3) */
#define DL_STR_Q_README_TEXT \
    "This folder is managed by DiskLight (restorable Quarantine).\r\n" \
    "Files moved here stay plain, unencrypted, and browsable until you restore\r\n" \
    "them or empty Quarantine inside DiskLight.\r\n\r\n" \
    "Moving files here frees 0 GB until you delete them from Quarantine.\r\n" \
    "Do NOT edit or delete manifest.tsv manually if you want one-click Undo.\r\n"

#define DL_STR_Q_SKIP_IN_USE            L"File is currently in use by another program"
#define DL_STR_Q_SKIP_ACCESS_DENIED     L"Access denied (try Restart as Administrator if needed)"
#define DL_STR_Q_SKIP_SAFETY_DENIED     L"Blocked by DiskLight safety deny-list"
#define DL_STR_Q_SKIP_LOW_SPACE         L"Not enough free space safety buffer (100 MB required)"
#define DL_STR_Q_SKIP_MISSING           L"File no longer exists"
#define DL_STR_Q_SKIP_REPARSE           L"Skipped symlink or reparse point"
#define DL_STR_Q_SKIP_MOVE_FAILED       L"Could not move file"

/* Step 5: Admin system caches, MFT, and Duplicates */
#define DL_STR_CAT_WIN_TEMP_TITLE       L"Windows Temp Files (Admin)"
#define DL_STR_CAT_WIN_TEMP_DESC        L"System-wide leftover temp files inside C:\\Windows\\Temp. Safe to clear when elevated."
#define DL_STR_CAT_WU_CACHE_TITLE       L"Windows Update Cache (Admin)"
#define DL_STR_CAT_WU_CACHE_DESC        L"Already-downloaded Windows Update installer files in SoftwareDistribution\\Download. Windows re-downloads anything it still needs."
#define DL_STR_CAT_MINIDUMP_TITLE       L"System Crash Minidumps (Admin)"
#define DL_STR_CAT_MINIDUMP_DESC        L"Old blue-screen diagnostic snapshots in C:\\Windows\\Minidump. Safe to clear unless debugging crashes."
#define DL_STR_CAT_DUPLICATES_TITLE     L"Duplicate Files"
#define DL_STR_CAT_DUPLICATES_DESC      L"Byte-for-byte verified identical files inside your personal folders (hard links skipped). DiskLight never lets you remove every copy — at least 1 always stays kept."

#endif /* DISKLIGHT_STRINGS_EN_H */
