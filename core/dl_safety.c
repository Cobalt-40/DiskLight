#include "dl_safety.h"
#include "dl_format.h"
#include "strings_en.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <wctype.h>

/* Case-insensitive exact match (locale-independent, matches NTFS ordinal rules). */
static bool wcs_ieq(const wchar_t *a, const wchar_t *b) {
    if (!a || !b) {
        return false;
    }
    return CompareStringOrdinal(a, -1, b, -1, TRUE) == CSTR_EQUAL;
}

static bool wcs_iprefix(const wchar_t *s, const wchar_t *prefix) {
    if (!s || !prefix) {
        return false;
    }
    size_t plen = wcslen(prefix);
    size_t slen = wcslen(s);
    if (slen < plen) {
        return false;
    }
    return CompareStringOrdinal(s, (int)plen, prefix, (int)plen, TRUE) == CSTR_EQUAL;
}

static bool is_ascii_drive_letter(wchar_t c) {
    return (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z');
}

static bool is_drive_root(const wchar_t *path) {
    return path &&
           is_ascii_drive_letter(path[0]) &&
           path[1] == L':' &&
           path[2] == L'\\' &&
           path[3] == L'\0';
}

static void strip_trailing_seps(wchar_t *path) {
    if (!path) {
        return;
    }
    size_t len = wcslen(path);
    while (len > 3 && path[len - 1] == L'\\') {
        path[--len] = L'\0';
    }
}

static void normalize_slashes(wchar_t *path) {
    if (!path) {
        return;
    }
    for (wchar_t *p = path; *p != L'\0'; p++) {
        if (*p == L'/') {
            *p = L'\\';
        }
    }
}

static void read_env_clean(const wchar_t *name, wchar_t *buf, size_t cap) {
    if (!buf || cap == 0) {
        return;
    }
    buf[0] = L'\0';
    DWORD n = GetEnvironmentVariableW(name, buf, (DWORD)cap);
    if (n == 0 || n >= cap) {
        buf[0] = L'\0';
        return;
    }
    normalize_slashes(buf);
    strip_trailing_seps(buf);
}

void dl_safety_init_live_context(DL_SafetyContext *ctx,
                                 wchar_t *win_buf,
                                 wchar_t *pf_buf,
                                 wchar_t *pfx86_buf,
                                 wchar_t *pd_buf,
                                 wchar_t *users_buf,
                                 wchar_t *cur_user_buf,
                                 wchar_t *od_buf,
                                 wchar_t *odc_buf,
                                 size_t buf_cap) {
    if (!ctx) {
        return;
    }
    memset(ctx, 0, sizeof(*ctx));

    read_env_clean(L"SystemRoot", win_buf, buf_cap);
    if (win_buf && win_buf[0] == L'\0') {
        read_env_clean(L"WINDIR", win_buf, buf_cap);
    }
    read_env_clean(L"ProgramFiles", pf_buf, buf_cap);
    read_env_clean(L"ProgramFiles(x86)", pfx86_buf, buf_cap);
    read_env_clean(L"ProgramData", pd_buf, buf_cap);
    read_env_clean(L"USERPROFILE", cur_user_buf, buf_cap);
    read_env_clean(L"OneDrive", od_buf, buf_cap);
    read_env_clean(L"OneDriveCommercial", odc_buf, buf_cap);

    /* Derive Users root from USERPROFILE (e.g. C:\Users\Alice -> C:\Users). */
    if (users_buf && buf_cap > 0) {
        users_buf[0] = L'\0';
        if (cur_user_buf && cur_user_buf[0] != L'\0') {
            dl_wcs_copy(users_buf, buf_cap, cur_user_buf);
            wchar_t *last_sep = wcsrchr(users_buf, L'\\');
            if (last_sep && last_sep > users_buf + 2) {
                *last_sep = L'\0';
                strip_trailing_seps(users_buf);
            } else {
                users_buf[0] = L'\0';
            }
        }
    }

    ctx->windows_dir       = (win_buf && win_buf[0]) ? win_buf : NULL;
    ctx->program_files     = (pf_buf && pf_buf[0]) ? pf_buf : NULL;
    ctx->program_files_x86 = (pfx86_buf && pfx86_buf[0]) ? pfx86_buf : NULL;
    ctx->program_data      = (pd_buf && pd_buf[0]) ? pd_buf : NULL;
    ctx->users_root        = (users_buf && users_buf[0]) ? users_buf : NULL;
    ctx->current_user_dir  = (cur_user_buf && cur_user_buf[0]) ? cur_user_buf : NULL;
    ctx->onedrive_dir      = (od_buf && od_buf[0]) ? od_buf : NULL;
    ctx->onedrive_comm_dir = (odc_buf && odc_buf[0]) ? odc_buf : NULL;
}

bool dl_path_canonicalize_w(const wchar_t *raw_path,
                            wchar_t *out, size_t out_cap) {
    if (!raw_path || !out || out_cap < 4) {
        if (out && out_cap > 0) {
            out[0] = L'\0';
        }
        return false;
    }
    out[0] = L'\0';

    /* Reject leading whitespace-only or empty inputs. */
    if (raw_path[0] == L'\0') {
        return false;
    }

    /* Copy to a mutable scratch buffer to normalize slashes before prefix checks. */
    size_t raw_len = wcslen(raw_path);
    wchar_t *norm = (wchar_t *)malloc((raw_len + 1) * sizeof(wchar_t));
    if (!norm) {
        return false;
    }
    wmemcpy(norm, raw_path, raw_len + 1);
    normalize_slashes(norm);

    const wchar_t *src = norm;

    /* Handle extended-length prefix "\\?\". Reject "\\?\UNC\..." and device paths. */
    if (wcs_iprefix(src, L"\\\\?\\")) {
        if (wcs_iprefix(src, L"\\\\?\\UNC\\")) {
            free(norm);
            return false;
        }
        src += 4;
    } else if (wcsncmp(src, L"\\\\", 2) == 0) {
        /* Reject UNC paths ("\\server\share") and device namespaces ("\\.\C:"). */
        free(norm);
        return false;
    }

    /* Must look like an absolute local drive path ("C:\..."). */
    if (!is_ascii_drive_letter(src[0]) || src[1] != L':' ||
        (src[2] != L'\\' && src[2] != L'\0')) {
        free(norm);
        return false;
    }

    /* Reject relative-to-drive forms like "C:" with no slash. */
    if (src[2] == L'\0') {
        free(norm);
        return false;
    }

    /* Reject alternate data streams (e.g. "C:\foo:bar"). Colons only allowed at index 1. */
    if (wcschr(src + 2, L':') != NULL) {
        free(norm);
        return false;
    }

    DWORD needed = GetFullPathNameW(src, (DWORD)out_cap, out, NULL);
    free(norm);

    if (needed == 0 || needed >= out_cap) {
        out[0] = L'\0';
        return false;
    }

    normalize_slashes(out);

    /* Ensure drive letter is uppercase for consistent display. */
    out[0] = (wchar_t)towupper((wint_t)out[0]);
    strip_trailing_seps(out);

    /* Guarantee canonical root stays "X:\". */
    if (is_ascii_drive_letter(out[0]) && out[1] == L':' && out[2] == L'\0') {
        if (out_cap < 4) {
            out[0] = L'\0';
            return false;
        }
        out[2] = L'\\';
        out[3] = L'\0';
    }

    return true;
}

bool dl_path_to_extended_w(const wchar_t *path,
                           wchar_t *out, size_t out_cap) {
    if (!path || !out || out_cap < 8) {
        if (out && out_cap > 0) {
            out[0] = L'\0';
        }
        return false;
    }
    out[0] = L'\0';

    /* Reuse canonicalization so callers can never sneak UNC or ".." past us. */
    wchar_t *canon = (wchar_t *)malloc(out_cap * sizeof(wchar_t));
    if (!canon) {
        return false;
    }
    bool ok = dl_path_canonicalize_w(path, canon, out_cap);
    if (!ok) {
        free(canon);
        return false;
    }

    size_t clen = wcslen(canon);
    if (clen + 5 > out_cap) {
        free(canon);
        return false;
    }

    wmemcpy(out, L"\\\\?\\", 4);
    wmemcpy(out + 4, canon, clen + 1);
    free(canon);
    return true;
}

bool dl_path_is_same_or_under(const wchar_t *path, const wchar_t *root) {
    if (!path || !root || path[0] == L'\0' || root[0] == L'\0') {
        return false;
    }
    size_t rlen = wcslen(root);
    while (rlen > 3 && root[rlen - 1] == L'\\') {
        rlen--;
    }

    size_t plen = wcslen(path);
    if (plen < rlen) {
        return false;
    }
    if (CompareStringOrdinal(path, (int)rlen, root, (int)rlen, TRUE) != CSTR_EQUAL) {
        return false;
    }
    /* Match exact directory or a proper child segment. */
    if (plen == rlen) {
        return true;
    }
    if (rlen == 3 && root[2] == L'\\') {
        /* Drive root already ends with '\'. */
        return true;
    }
    return path[rlen] == L'\\';
}

bool dl_path_is_strictly_under(const wchar_t *path, const wchar_t *root) {
    if (!dl_path_is_same_or_under(path, root)) {
        return false;
    }
    size_t rlen = wcslen(root);
    while (rlen > 3 && root[rlen - 1] == L'\\') {
        rlen--;
    }
    size_t plen = wcslen(path);
    while (plen > 3 && path[plen - 1] == L'\\') {
        plen--;
    }
    return plen > rlen;
}

/* Check if any path component matches `segment` (case-insensitive). */
static bool path_has_segment(const wchar_t *path, const wchar_t *segment) {
    if (!path || !segment) {
        return false;
    }
    size_t seg_len = wcslen(segment);
    const wchar_t *p = path;
    while (*p != L'\0') {
        while (*p == L'\\') {
            p++;
        }
        if (*p == L'\0') {
            break;
        }
        const wchar_t *end = wcschr(p, L'\\');
        size_t len = end ? (size_t)(end - p) : wcslen(p);
        if (len == seg_len &&
            CompareStringOrdinal(p, (int)len, segment, (int)seg_len, TRUE) == CSTR_EQUAL) {
            return true;
        }
        p = end ? end : (p + len);
    }
    return false;
}

/* Check if path contains an exact consecutive multi-segment sequence like "Network\Cookies". */
static bool path_has_subpath(const wchar_t *path, const wchar_t *subpath) {
    if (!path || !subpath) {
        return false;
    }
    size_t sub_len = wcslen(subpath);
    const wchar_t *p = path;
    while (*p != L'\0') {
        while (*p == L'\\') {
            p++;
        }
        if (*p == L'\0') {
            break;
        }
        size_t rem = wcslen(p);
        if (rem >= sub_len &&
            CompareStringOrdinal(p, (int)sub_len, subpath, (int)sub_len, TRUE) == CSTR_EQUAL &&
            (p[sub_len] == L'\0' || p[sub_len] == L'\\')) {
            return true;
        }
        const wchar_t *next = wcschr(p, L'\\');
        if (!next) {
            break;
        }
        p = next + 1;
    }
    return false;
}

/* Check if the final component (file/folder name) matches `name`. */
static bool path_basename_ieq(const wchar_t *path, const wchar_t *name) {
    if (!path || !name) {
        return false;
    }
    const wchar_t *last = wcsrchr(path, L'\\');
    const wchar_t *base = last ? (last + 1) : path;
    return wcs_ieq(base, name);
}

static bool is_under_browser_root(const wchar_t *path) {
    return path_has_subpath(path, L"Google\\Chrome\\User Data") ||
           path_has_subpath(path, L"Microsoft\\Edge\\User Data") ||
           path_has_subpath(path, L"BraveSoftware\\Brave-Browser\\User Data") ||
           path_has_subpath(path, L"Vivaldi\\User Data") ||
           path_has_subpath(path, L"Opera Software") ||
           path_has_subpath(path, L"Mozilla\\Firefox\\Profiles");
}

static bool is_protected_browser_item(const wchar_t *path) {
    if (!is_under_browser_root(path)) {
        return false;
    }

    /* Protected directories/files inside browser profiles (never touch even if passed in). */
    static const wchar_t *const kProtectedNames[] = {
        L"Login Data",
        L"Login Data For Account",
        L"Login Data-journal",
        L"Cookies",
        L"Cookies-journal",
        L"History",
        L"History-journal",
        L"Bookmarks",
        L"Bookmarks.bak",
        L"Web Data",
        L"Web Data-journal",
        L"Preferences",
        L"Secure Preferences",
        L"Local State",
        L"Extension Cookies",
        L"key4.db",
        L"key3.db",
        L"logins.json",
        L"places.sqlite",
        L"cookies.sqlite",
        L"cert9.db",
        L"formhistory.sqlite",
        L"permissions.sqlite"
    };
    const size_t kCount = sizeof(kProtectedNames) / sizeof(kProtectedNames[0]);
    for (size_t i = 0; i < kCount; i++) {
        if (path_basename_ieq(path, kProtectedNames[i]) ||
            path_has_segment(path, kProtectedNames[i])) {
            return true;
        }
    }

    /* Never touch IndexedDB, Service Worker, Extensions, Local Storage, or Sessions. */
    static const wchar_t *const kProtectedDirs[] = {
        L"IndexedDB",
        L"Service Worker",
        L"Extensions",
        L"Local Extension Settings",
        L"Local Storage",
        L"Session Storage",
        L"Sessions",
        L"Sync Data",
        L"storage"
    };
    const size_t kDirCount = sizeof(kProtectedDirs) / sizeof(kProtectedDirs[0]);
    for (size_t i = 0; i < kDirCount; i++) {
        if (path_has_segment(path, kProtectedDirs[i])) {
            return true;
        }
    }

    return false;
}

static bool is_protected_secret_path(const wchar_t *path) {
    return path_has_segment(path, L".ssh") ||
           path_has_segment(path, L".gnupg") ||
           path_has_segment(path, L".aws") ||
           path_has_segment(path, L".azure") ||
           path_has_segment(path, L".kube") ||
           path_has_subpath(path, L"Microsoft\\Credentials") ||
           path_has_subpath(path, L"Microsoft\\Crypto") ||
           path_has_subpath(path, L"Microsoft\\Protect") ||
           path_has_subpath(path, L"Microsoft\\Vault");
}

static bool is_protected_system_top_folder(const wchar_t *path) {
    /* Catch system-protected folders on ANY internal drive (not only C:). */
    if (!is_ascii_drive_letter(path[0]) || path[1] != L':' || path[2] != L'\\') {
        return false;
    }
    const wchar_t *after = path + 3;
    static const wchar_t *const kTopProtected[] = {
        L"System Volume Information",
        L"$Recycle.Bin",
        L"Recovery",
        L"Boot",
        L"Config.Msi",
        L"Windows"
    };
    const size_t kCount = sizeof(kTopProtected) / sizeof(kTopProtected[0]);
    for (size_t i = 0; i < kCount; i++) {
        size_t slen = wcslen(kTopProtected[i]);
        if (CompareStringOrdinal(after, (int)slen, kTopProtected[i], (int)slen, TRUE) == CSTR_EQUAL &&
            (after[slen] == L'\0' || after[slen] == L'\\')) {
            return true;
        }
    }
    return false;
}

static bool is_cloud_sync_path(const wchar_t *path, const DL_SafetyContext *ctx) {
    if (ctx->onedrive_dir && dl_path_is_same_or_under(path, ctx->onedrive_dir)) {
        return true;
    }
    if (ctx->onedrive_comm_dir && dl_path_is_same_or_under(path, ctx->onedrive_comm_dir)) {
        return true;
    }
    /* Conservative folder-name guard for OneDrive / common cloud sync roots. */
    if (path_has_segment(path, L"OneDrive") ||
        path_has_segment(path, L"iCloudDrive") ||
        path_has_segment(path, L"Dropbox")) {
        return true;
    }
    return false;
}

static bool is_allowed_admin_sys_cache_child(const wchar_t *canon, const DL_SafetyContext *ctx) {
    if (!ctx || !ctx->allow_admin_sys_caches || !ctx->windows_dir) {
        return false;
    }
    static const wchar_t *const kRelRoots[3] = {
        L"\\Temp",
        L"\\SoftwareDistribution\\Download",
        L"\\Minidump"
    };
    for (size_t i = 0; i < 3; i++) {
        wchar_t allowed[512];
        if (dl_wcs_copy(allowed, 512, ctx->windows_dir) &&
            dl_wcs_append(allowed, 512, kRelRoots[i]) &&
            dl_path_is_strictly_under(canon, allowed)) {
            return true;
        }
    }
    return false;
}

DL_SafetyVerdict dl_safety_check_move_path_w(const wchar_t *raw_path,
                                             const DL_SafetyContext *ctx) {
    if (!raw_path || raw_path[0] == L'\0') {
        return DL_SAFE_DENY_EMPTY;
    }

    /* Early reject for UNC and raw device paths before Win32 canonicalization. */
    if ((raw_path[0] == L'\\' || raw_path[0] == L'/') &&
        (raw_path[1] == L'\\' || raw_path[1] == L'/')) {
        if (!wcs_iprefix(raw_path, L"\\\\?\\") || wcs_iprefix(raw_path, L"\\\\?\\UNC\\")) {
            return DL_SAFE_DENY_NETWORK_OR_DEVICE;
        }
    }

    const size_t cap = 4096;
    size_t raw_len = wcslen(raw_path);
    size_t canon_cap = (raw_len + 64 > cap) ? (raw_len + 64) : cap;
    wchar_t *canon = (wchar_t *)malloc(canon_cap * sizeof(wchar_t));
    if (!canon) {
        return DL_SAFE_DENY_CANON_FAILED;
    }

    if (!dl_path_canonicalize_w(raw_path, canon, canon_cap)) {
        free(canon);
        return DL_SAFE_DENY_CANON_FAILED;
    }

    DL_SafetyContext live_ctx;
    wchar_t win_buf[MAX_PATH] = {0};
    wchar_t pf_buf[MAX_PATH] = {0};
    wchar_t pfx86_buf[MAX_PATH] = {0};
    wchar_t pd_buf[MAX_PATH] = {0};
    wchar_t users_buf[MAX_PATH] = {0};
    wchar_t cur_user_buf[MAX_PATH] = {0};
    wchar_t od_buf[MAX_PATH] = {0};
    wchar_t odc_buf[MAX_PATH] = {0};

    const DL_SafetyContext *c = ctx;
    if (!c) {
        dl_safety_init_live_context(&live_ctx, win_buf, pf_buf, pfx86_buf,
                                    pd_buf, users_buf, cur_user_buf,
                                    od_buf, odc_buf, MAX_PATH);
        c = &live_ctx;
    }

    DL_SafetyVerdict v = DL_SAFE_OK;

    if (is_drive_root(canon)) {
        v = DL_SAFE_DENY_DRIVE_ROOT;
    } else if (is_protected_system_top_folder(canon) ||
               (c->windows_dir && dl_path_is_same_or_under(canon, c->windows_dir))) {
        v = is_allowed_admin_sys_cache_child(canon, c)
                ? DL_SAFE_OK
                : DL_SAFE_DENY_WINDOWS_SYSTEM;
    } else if ((c->program_files && dl_path_is_same_or_under(canon, c->program_files)) ||
               (c->program_files_x86 && dl_path_is_same_or_under(canon, c->program_files_x86))) {
        v = DL_SAFE_DENY_PROGRAM_FILES;
    } else if (c->program_data && dl_path_is_same_or_under(canon, c->program_data)) {
        v = DL_SAFE_DENY_PROGRAM_DATA;
    } else if (c->users_root && wcs_ieq(canon, c->users_root)) {
        v = DL_SAFE_DENY_USER_ROOT;
    } else if (c->current_user_dir && wcs_ieq(canon, c->current_user_dir)) {
        v = DL_SAFE_DENY_USER_ROOT;
    } else if (c->users_root && c->current_user_dir &&
               dl_path_is_strictly_under(canon, c->users_root) &&
               !dl_path_is_same_or_under(canon, c->current_user_dir)) {
        /* Anything under C:\Users\<SomeoneElse> is strictly forbidden. */
        v = DL_SAFE_DENY_OTHER_USER;
    } else if (is_cloud_sync_path(canon, c)) {
        v = DL_SAFE_DENY_CLOUD_SYNC;
    } else if (is_protected_secret_path(canon)) {
        v = DL_SAFE_DENY_SECRETS;
    } else if (is_protected_browser_item(canon)) {
        v = DL_SAFE_DENY_BROWSER_DATA;
    } else if (path_has_segment(canon, L".DiskLight-Quarantine") ||
               path_has_subpath(canon, L"DiskLight\\Quarantine")) {
        v = DL_SAFE_DENY_QUARANTINE_INTERNAL;
    }

    free(canon);
    return v;
}

const wchar_t *dl_safety_verdict_text(DL_SafetyVerdict verdict) {
    switch (verdict) {
        case DL_SAFE_OK:                      return DL_STR_SAFE_OK;
        case DL_SAFE_DENY_EMPTY:              return DL_STR_SAFE_EMPTY;
        case DL_SAFE_DENY_NETWORK_OR_DEVICE:  return DL_STR_SAFE_NETWORK_OR_DEVICE;
        case DL_SAFE_DENY_DRIVE_ROOT:         return DL_STR_SAFE_DRIVE_ROOT;
        case DL_SAFE_DENY_WINDOWS_SYSTEM:     return DL_STR_SAFE_WINDOWS_SYSTEM;
        case DL_SAFE_DENY_PROGRAM_FILES:      return DL_STR_SAFE_PROGRAM_FILES;
        case DL_SAFE_DENY_PROGRAM_DATA:       return DL_STR_SAFE_PROGRAM_DATA;
        case DL_SAFE_DENY_USER_ROOT:          return DL_STR_SAFE_USER_ROOT;
        case DL_SAFE_DENY_OTHER_USER:         return DL_STR_SAFE_OTHER_USER;
        case DL_SAFE_DENY_CLOUD_SYNC:         return DL_STR_SAFE_CLOUD_SYNC;
        case DL_SAFE_DENY_SECRETS:            return DL_STR_SAFE_SECRETS;
        case DL_SAFE_DENY_BROWSER_DATA:       return DL_STR_SAFE_BROWSER_DATA;
        case DL_SAFE_DENY_QUARANTINE_INTERNAL:return DL_STR_SAFE_QUARANTINE_INTERNAL;
        case DL_SAFE_DENY_CANON_FAILED:       return DL_STR_SAFE_CANON_FAILED;
        default:                              return DL_STR_SAFE_CANON_FAILED;
    }
}

static bool file_exists_w(const wchar_t *path) {
    DWORD attrs = GetFileAttributesW(path);
    return attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_DIRECTORY);
}

DL_StorageMode dl_detect_storage_mode_w(const wchar_t *exe_dir) {
    if (!exe_dir || exe_dir[0] == L'\0') {
        return DL_STORAGE_STANDARD;
    }
    wchar_t marker[MAX_PATH * 2];
    if (dl_wcs_copy(marker, sizeof(marker) / sizeof(marker[0]), exe_dir) &&
        dl_wcs_append(marker, sizeof(marker) / sizeof(marker[0]), L"\\portable.txt") &&
        file_exists_w(marker)) {
        return DL_STORAGE_PORTABLE;
    }
    if (dl_wcs_copy(marker, sizeof(marker) / sizeof(marker[0]), exe_dir) &&
        dl_wcs_append(marker, sizeof(marker) / sizeof(marker[0]), L"\\DiskLight.ini") &&
        file_exists_w(marker)) {
        return DL_STORAGE_PORTABLE;
    }
    return DL_STORAGE_STANDARD;
}

bool dl_dir_is_writable_w(const wchar_t *dir_path) {
    if (!dir_path || dir_path[0] == L'\0') {
        return false;
    }
    wchar_t probe[MAX_PATH * 2];
    DWORD pid = GetCurrentProcessId();
    wchar_t name[64];
    int n = swprintf(name, 64, L"\\.dl_write_test_%lu.tmp", (unsigned long)pid);
    if (n <= 0) {
        return false;
    }
    if (!dl_wcs_copy(probe, sizeof(probe) / sizeof(probe[0]), dir_path) ||
        !dl_wcs_append(probe, sizeof(probe) / sizeof(probe[0]), name)) {
        return false;
    }
    HANDLE h = CreateFileW(probe, GENERIC_WRITE, 0, NULL, CREATE_NEW,
                           FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    CloseHandle(h);
    return true;
}
