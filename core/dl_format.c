#include "dl_format.h"
#include "strings_en.h"

#include <stdio.h>
#include <string.h>
#include <wchar.h>

static uint64_t filetime_to_u64(FILETIME ft) {
    return ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
}

bool dl_wcs_copy(wchar_t *out, size_t out_cap, const wchar_t *src) {
    if (!out || out_cap == 0 || !src) {
        if (out && out_cap > 0) {
            out[0] = L'\0';
        }
        return false;
    }
    size_t len = wcslen(src);
    if (len >= out_cap) {
        wmemcpy(out, src, out_cap - 1);
        out[out_cap - 1] = L'\0';
        return false;
    }
    wmemcpy(out, src, len + 1);
    return true;
}

bool dl_wcs_append(wchar_t *out, size_t out_cap, const wchar_t *src) {
    if (!out || out_cap == 0 || !src) {
        return false;
    }
    size_t cur = wcsnlen(out, out_cap);
    if (cur >= out_cap) {
        out[out_cap - 1] = L'\0';
        return false;
    }
    size_t add = wcslen(src);
    if (cur + add >= out_cap) {
        size_t avail = out_cap - 1 - cur;
        if (avail > 0) {
            wmemcpy(out + cur, src, avail);
        }
        out[out_cap - 1] = L'\0';
        return false;
    }
    wmemcpy(out + cur, src, add + 1);
    return true;
}

size_t dl_format_bytes(uint64_t bytes, wchar_t *out, size_t out_cap) {
    if (!out || out_cap == 0) {
        return 0;
    }
    out[0] = L'\0';

    static const wchar_t *const kUnits[] = {
        L"B", L"KB", L"MB", L"GB", L"TB", L"PB"
    };
    const size_t kNumUnits = sizeof(kUnits) / sizeof(kUnits[0]);

    if (bytes < 1024ULL) {
        int n = swprintf(out, out_cap, L"%llu %ls",
                         (unsigned long long)bytes, kUnits[0]);
        return (n > 0 && (size_t)n < out_cap) ? (size_t)n : 0;
    }

    double val = (double)bytes;
    size_t unit = 0;
    while (val >= 1024.0 && unit + 1 < kNumUnits) {
        val /= 1024.0;
        unit++;
    }

    /* Round to 1 decimal place for values < 100, whole numbers for >= 100.
     * Avoid displaying "1024 KB" by promoting once if rounding crosses 1024. */
    if (unit + 1 < kNumUnits && val >= 1023.5) {
        val /= 1024.0;
        unit++;
    }

    int n = 0;
    if (val < 100.0) {
        n = swprintf(out, out_cap, L"%.1f %ls", val, kUnits[unit]);
    } else {
        n = swprintf(out, out_cap, L"%.0f %ls", val, kUnits[unit]);
    }

    return (n > 0 && (size_t)n < out_cap) ? (size_t)n : 0;
}

size_t dl_format_count(uint64_t value, wchar_t *out, size_t out_cap) {
    if (!out || out_cap == 0) {
        return 0;
    }
    wchar_t digits[32];
    int dlen = swprintf(digits, 32, L"%llu", (unsigned long long)value);
    if (dlen <= 0) {
        out[0] = L'\0';
        return 0;
    }

    size_t commas = (size_t)(dlen - 1) / 3;
    size_t total = (size_t)dlen + commas;
    if (total + 1 > out_cap) {
        out[0] = L'\0';
        return 0;
    }

    size_t dst = 0;
    for (int i = 0; i < dlen; i++) {
        out[dst++] = digits[i];
        int rem = dlen - 1 - i;
        if (rem > 0 && (rem % 3) == 0) {
            out[dst++] = L',';
        }
    }
    out[dst] = L'\0';
    return dst;
}

uint64_t dl_filetime_age_days(FILETIME older, FILETIME now) {
    const uint64_t kTicksPerDay = 86400ULL * 10000000ULL;
    uint64_t t_old = filetime_to_u64(older);
    uint64_t t_now = filetime_to_u64(now);
    if (t_now <= t_old) {
        return 0;
    }
    return (t_now - t_old) / kTicksPerDay;
}

static bool same_ymd(const SYSTEMTIME *a, const SYSTEMTIME *b) {
    return a->wYear == b->wYear && a->wMonth == b->wMonth && a->wDay == b->wDay;
}

size_t dl_format_filetime_friendly(FILETIME ft_utc, FILETIME now_utc,
                                   wchar_t *out, size_t out_cap) {
    if (!out || out_cap == 0) {
        return 0;
    }
    out[0] = L'\0';

    if (ft_utc.dwHighDateTime == 0 && ft_utc.dwLowDateTime == 0) {
        dl_wcs_copy(out, out_cap, DL_STR_DATE_UNKNOWN);
        return wcslen(out);
    }

    SYSTEMTIME st_utc, st_loc;
    SYSTEMTIME now_st_utc, now_st_loc;
    if (!FileTimeToSystemTime(&ft_utc, &st_utc) ||
        !SystemTimeToTzSpecificLocalTime(NULL, &st_utc, &st_loc) ||
        !FileTimeToSystemTime(&now_utc, &now_st_utc) ||
        !SystemTimeToTzSpecificLocalTime(NULL, &now_st_utc, &now_st_loc)) {
        dl_wcs_copy(out, out_cap, DL_STR_DATE_UNKNOWN);
        return wcslen(out);
    }

    if (same_ymd(&st_loc, &now_st_loc)) {
        int n = swprintf(out, out_cap, L"%ls %02u:%02u",
                         DL_STR_DATE_TODAY, st_loc.wHour, st_loc.wMinute);
        return (n > 0 && (size_t)n < out_cap) ? (size_t)n : 0;
    }

    /* Check yesterday using local midnight math (avoids DST off-by-one bugs). */
    const uint64_t kTicksPerDay = 86400ULL * 10000000ULL;
    SYSTEMTIME now_midnight = now_st_loc;
    now_midnight.wHour = 0;
    now_midnight.wMinute = 0;
    now_midnight.wSecond = 0;
    now_midnight.wMilliseconds = 0;

    FILETIME ft_now_midnight;
    if (SystemTimeToFileTime(&now_midnight, &ft_now_midnight)) {
        uint64_t y_val = filetime_to_u64(ft_now_midnight);
        if (y_val >= kTicksPerDay) {
            y_val -= kTicksPerDay;
            FILETIME ft_yest;
            ft_yest.dwLowDateTime  = (DWORD)(y_val & 0xFFFFFFFFULL);
            ft_yest.dwHighDateTime = (DWORD)(y_val >> 32);
            SYSTEMTIME st_yest;
            if (FileTimeToSystemTime(&ft_yest, &st_yest) &&
                same_ymd(&st_loc, &st_yest)) {
                int n = swprintf(out, out_cap, L"%ls %02u:%02u",
                                 DL_STR_DATE_YESTERDAY, st_loc.wHour, st_loc.wMinute);
                return (n > 0 && (size_t)n < out_cap) ? (size_t)n : 0;
            }
        }
    }

    static const wchar_t *const kMonths[12] = {
        L"Jan", L"Feb", L"Mar", L"Apr", L"May", L"Jun",
        L"Jul", L"Aug", L"Sep", L"Oct", L"Nov", L"Dec"
    };
    const wchar_t *mon = (st_loc.wMonth >= 1 && st_loc.wMonth <= 12)
                             ? kMonths[st_loc.wMonth - 1]
                             : L"???";

    int n = swprintf(out, out_cap, L"%ls %u, %u", mon, st_loc.wDay, st_loc.wYear);
    return (n > 0 && (size_t)n < out_cap) ? (size_t)n : 0;
}
