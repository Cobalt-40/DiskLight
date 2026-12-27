#ifndef DISKLIGHT_SYSTEM_H
#define DISKLIGHT_SYSTEM_H

/*
 * System inspection helpers:
 *  - Internal fixed drive enumeration (excludes USB/external/network drives)
 *  - Running-app detector (6 browsers + Discord, Steam, Spotify, Teams, Slack)
 *  - Admin elevation query (never triggers UAC)
 *
 * Pure C11/C17 + Win32 kernel32/advapi32 — NO UI code.
 */

#include "dl_types.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

#define DL_MAX_DRIVES 26

typedef struct DL_DriveInfo {
    wchar_t  root[4];          /* e.g. L"C:\\" */
    wchar_t  label[64];        /* volume label (may be empty) */
    wchar_t  filesystem[16];   /* e.g. L"NTFS" */
    uint64_t total_bytes;
    uint64_t free_bytes;
    uint64_t quarantine_bytes; /* filled by Quarantine engine in Step 3 */
    bool     is_system_drive;  /* true if matches %SystemDrive% */
} DL_DriveInfo;

/* Bitmask of detected running apps (never auto-killed). */
enum {
    DL_APP_NONE    = 0u,
    DL_APP_CHROME  = 1u << 0,
    DL_APP_EDGE    = 1u << 1,
    DL_APP_FIREFOX = 1u << 2,
    DL_APP_BRAVE   = 1u << 3,
    DL_APP_OPERA   = 1u << 4,
    DL_APP_VIVALDI = 1u << 5,
    DL_APP_DISCORD = 1u << 6,
    DL_APP_STEAM   = 1u << 7,
    DL_APP_SPOTIFY = 1u << 8,
    DL_APP_TEAMS   = 1u << 9,
    DL_APP_SLACK   = 1u << 10
};

/* Enumerate internal fixed drives only.
 * Excludes removable drives, network shares, optical/RAM drives, and
 * USB-attached external SSDs/HDDs that Windows reports as DRIVE_FIXED.
 * Returns number of drives written into `out_drives`. */
size_t dl_drives_enumerate(DL_DriveInfo *out_drives, size_t max_drives);

/* Query free & total bytes on a drive root (e.g. L"C:\\").
 * Returns true on success. */
bool dl_drive_get_space(const wchar_t *drive_root,
                        uint64_t *out_free, uint64_t *out_total);

/* Snapshot running processes via CreateToolhelp32Snapshot.
 * Returns a bitmask of DL_APP_* flags. */
uint32_t dl_detect_running_apps(void);

/* Format detected running apps into a concise display string:
 * e.g. L"Chrome . Discord . Steam" (uses middle dot L"\x00B7").
 * Returns number of characters written (0 if mask == 0). */
size_t dl_format_running_apps(uint32_t mask, wchar_t *out, size_t out_cap);

/* Return the plain display name for a single DL_APP_* bit (or NULL). */
const wchar_t *dl_app_display_name(uint32_t app_flag);

/* Return true if the current process is running elevated (Administrator). */
bool dl_is_elevated(void);

#endif /* DISKLIGHT_SYSTEM_H */
