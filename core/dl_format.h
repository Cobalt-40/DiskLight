#ifndef DISKLIGHT_FORMAT_H
#define DISKLIGHT_FORMAT_H

/*
 * Formatting and time helpers (64-bit byte counts, counts with commas,
 * Windows FILETIME age and human-friendly dates). Pure C + kernel32 only.
 */

#include "dl_types.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

/* Format byte count using base-1024 Explorer-style units (B, KB, MB, GB, TB).
 * Example: 1536 -> "1.5 KB", 0 -> "0 B", 5200000000 -> "4.8 GB".
 * Returns number of characters written (excluding NUL), or 0 on error. */
size_t dl_format_bytes(uint64_t bytes, wchar_t *out, size_t out_cap);

/* Format an unsigned 64-bit count with English thousands separators.
 * Example: 1234567 -> "1,234,567". */
size_t dl_format_count(uint64_t value, wchar_t *out, size_t out_cap);

/* Safe bounded wide-string copy. Always NUL-terminates when out_cap > 0.
 * Returns false if truncated or invalid arguments. */
bool dl_wcs_copy(wchar_t *out, size_t out_cap, const wchar_t *src);

/* Safe bounded wide-string append. Always NUL-terminates when out_cap > 0.
 * Returns false if truncated or invalid arguments. */
bool dl_wcs_append(wchar_t *out, size_t out_cap, const wchar_t *src);

#ifdef _WIN32
/* Compute age in whole days between `older` and `now` (UTC FILETIMEs).
 * If `older` is in the future relative to `now`, returns 0. */
uint64_t dl_filetime_age_days(FILETIME older, FILETIME now);

/* Format a UTC FILETIME in local time:
 *   same local day -> "Today 22:14"
 *   previous day   -> "Yesterday 09:05"
 *   otherwise      -> "Dec 20, 2026"
 * `now_utc` may be provided for deterministic tests. */
size_t dl_format_filetime_friendly(FILETIME ft_utc, FILETIME now_utc,
                                   wchar_t *out, size_t out_cap);
#endif

#endif /* DISKLIGHT_FORMAT_H */
