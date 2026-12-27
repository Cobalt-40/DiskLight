#ifndef DISKLIGHT_ADMIN_SCAN_H
#define DISKLIGHT_ADMIN_SCAN_H

/*
 * Elevated NTFS MFT fast-enumeration probe (read-only).
 * Gracefully falls back when running non-admin or on non-NTFS volumes.
 * Pure C11/C17 + kernel32 — NO UI code.
 */

#include "dl_types.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

typedef struct DL_MftVolumeInfo {
    bool     mft_available;
    DWORD    last_error;
    uint64_t total_records;
    uint64_t bytes_per_cluster;
    uint64_t mft_size_bytes;
    uint64_t enumerated_entries;
    uint64_t enum_duration_ms;
} DL_MftVolumeInfo;

/* Query NTFS MFT metadata (requires Administrator privileges).
 * If `enumerate_entries` is true and elevated, walks FSCTL_ENUM_USN_DATA
 * to measure fast MFT entry count without touching directory recursion. */
bool dl_mft_probe_volume(wchar_t drive_letter,
                         bool enumerate_entries,
                         const volatile LONG *cancel_flag,
                         DL_MftVolumeInfo *out_info);

#endif /* DISKLIGHT_ADMIN_SCAN_H */
