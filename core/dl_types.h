#ifndef DISKLIGHT_TYPES_H
#define DISKLIGHT_TYPES_H

/*
 * Shared core types and constants for DiskLight.
 * Pure C11/C17 — NO UI headers (no HWND, no GDI, no commctrl).
 */

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#define DL_VERSION_MAJOR 0
#define DL_VERSION_MINOR 1
#define DL_VERSION_PATCH 0
#define DL_VERSION_LABEL "beta"

/* Default user-facing thresholds (locked in for v0.1). */
#define DL_DEFAULT_OLD_INSTALLER_DAYS   30u
#define DL_DEFAULT_LARGE_FILE_BYTES     (100ULL * 1024ULL * 1024ULL) /* 100 MB */
#define DL_DEFAULT_LARGE_FILE_DAYS      90u
#define DL_DEFAULT_QUARANTINE_WARN_BYTES (5ULL * 1024ULL * 1024ULL * 1024ULL) /* 5 GB */
#define DL_DEFAULT_LOW_FREE_WARN_BYTES   (5ULL * 1024ULL * 1024ULL * 1024ULL) /* 5 GB */
#define DL_DEFAULT_AUTO_EMPTY_DAYS      30u /* default value when enabled; setting defaults to Never (0) */
#define DL_SAFETY_FREE_BUFFER_BYTES     (100ULL * 1024ULL * 1024ULL) /* 100 MB buffer before moving */

/* Scan mode chosen on Launch screen. */
typedef enum DL_ScanMode {
    DL_MODE_LIGHT  = 0,
    DL_MODE_DEEP   = 1,
    DL_MODE_CUSTOM = 2
} DL_ScanMode;

/* Safety / risk classification shown as pills & colors in Review. */
typedef enum DL_RiskLevel {
    DL_RISK_SAFE   = 0, /* pre-checked in Light mode */
    DL_RISK_CHECK  = 1, /* unchecked by default (Deep / Custom) */
    DL_RISK_INFO   = 2, /* read-only Windows-managed row (no checkbox) */
    DL_RISK_IN_USE = 3  /* locked or app currently running (no checkbox) */
} DL_RiskLevel;

/* Result of checking a path against the hard-coded move-engine deny-list. */
typedef enum DL_SafetyVerdict {
    DL_SAFE_OK = 0,
    DL_SAFE_DENY_EMPTY,
    DL_SAFE_DENY_NETWORK_OR_DEVICE,
    DL_SAFE_DENY_DRIVE_ROOT,
    DL_SAFE_DENY_WINDOWS_SYSTEM,
    DL_SAFE_DENY_PROGRAM_FILES,
    DL_SAFE_DENY_PROGRAM_DATA,
    DL_SAFE_DENY_USER_ROOT,
    DL_SAFE_DENY_OTHER_USER,
    DL_SAFE_DENY_CLOUD_SYNC,
    DL_SAFE_DENY_SECRETS,
    DL_SAFE_DENY_BROWSER_DATA,
    DL_SAFE_DENY_QUARANTINE_INTERNAL,
    DL_SAFE_DENY_CANON_FAILED
} DL_SafetyVerdict;

/* App storage mode: standard %LOCALAPPDATA%\DiskLight or portable beside .exe. */
typedef enum DL_StorageMode {
    DL_STORAGE_STANDARD = 0,
    DL_STORAGE_PORTABLE = 1
} DL_StorageMode;

#endif /* DISKLIGHT_TYPES_H */
