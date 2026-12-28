#include "dl_scanner.h"
#include "dl_duplicates.h"
#include "dl_format.h"
#include "strings_en.h"

#include <objbase.h>
#include <shlobj.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef FILE_ATTRIBUTE_RECALL_ON_OPEN
#define FILE_ATTRIBUTE_RECALL_ON_OPEN 0x00040000UL
#endif
#ifndef FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
#define FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS 0x00400000UL
#endif
#ifndef FIND_FIRST_EX_LARGE_FETCH
#define FIND_FIRST_EX_LARGE_FETCH 0x00000002UL
#endif

#define DL_SCAN_MAX_DEPTH 64
#define DL_PROGRESS_EVERY_N_FILES 256u

typedef struct ScanState {
    uint64_t files_seen;
    uint64_t bytes_seen;
    bool     cancelled;
} ScanState;

static wchar_t *dup_wstr(const wchar_t *s) {
    if (!s) {
        return NULL;
    }
    size_t len = wcslen(s);
    wchar_t *copy = (wchar_t *)malloc((len + 1) * sizeof(wchar_t));
    if (!copy) {
        return NULL;
    }
    wmemcpy(copy, s, len + 1);
    return copy;
}

static wchar_t *dup_wfmt(const wchar_t *fmt, const wchar_t *arg) {
    wchar_t buf[512];
    int n = swprintf(buf, 512, fmt, arg ? arg : L"");
    if (n < 0) {
        return dup_wstr(arg ? arg : L"");
    }
    return dup_wstr(buf);
}

static bool is_cancelled(const DL_ScanOptions *opts, ScanState *st) {
    if (st && st->cancelled) {
        return true;
    }
    if (opts && opts->cancel_flag) {
        if (InterlockedCompareExchange((volatile LONG *)opts->cancel_flag, 0, 0) != 0) {
            if (st) {
                st->cancelled = true;
            }
            return true;
        }
    }
    return false;
}

static bool is_dot_or_dotdot(const wchar_t *name) {
    return (name[0] == L'.' && name[1] == L'\0') ||
           (name[0] == L'.' && name[1] == L'.' && name[2] == L'\0');
}

static bool is_excluded_path(const wchar_t *path, const DL_ScanOptions *opts) {
    if (!opts || !opts->exclude_dirs || opts->exclude_count == 0) {
        return false;
    }
    for (size_t i = 0; i < opts->exclude_count; i++) {
        if (opts->exclude_dirs[i] &&
            dl_path_is_same_or_under(path, opts->exclude_dirs[i])) {
            return true;
        }
    }
    return false;
}

static bool is_cloud_placeholder_attr(DWORD attrs) {
    const DWORD kCloudMask = FILE_ATTRIBUTE_OFFLINE |
                             FILE_ATTRIBUTE_RECALL_ON_OPEN |
                             FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;
    return (attrs & kCloudMask) != 0;
}

static uint64_t logical_size_from_ffd(const WIN32_FIND_DATAW *ffd) {
    return ((uint64_t)ffd->nFileSizeHigh << 32) | (uint64_t)ffd->nFileSizeLow;
}

static uint64_t actual_disk_size(const wchar_t *ext_path,
                                 const WIN32_FIND_DATAW *ffd) {
    uint64_t logical = logical_size_from_ffd(ffd);
    if ((ffd->dwFileAttributes & (FILE_ATTRIBUTE_SPARSE_FILE | FILE_ATTRIBUTE_COMPRESSED)) == 0) {
        return logical;
    }
    DWORD high = 0;
    SetLastError(ERROR_SUCCESS);
    DWORD low = GetCompressedFileSizeW(ext_path, &high);
    if (low == INVALID_FILE_SIZE && GetLastError() != ERROR_SUCCESS) {
        return logical;
    }
    return ((uint64_t)high << 32) | (uint64_t)low;
}

static bool matches_extension(const wchar_t *path,
                              const wchar_t *const *exts,
                              size_t ext_count) {
    if (!exts || ext_count == 0) {
        return true;
    }
    const wchar_t *base = wcsrchr(path, L'\\');
    base = base ? (base + 1) : path;
    const wchar_t *dot = wcsrchr(base, L'.');
    if (!dot) {
        return false;
    }
    for (size_t i = 0; i < ext_count; i++) {
        if (exts[i] && CompareStringOrdinal(dot, -1, exts[i], -1, TRUE) == CSTR_EQUAL) {
            return true;
        }
    }
    return false;
}

static bool group_add_file(DL_ScanGroup *g,
                           const wchar_t *canon_path,
                           uint64_t disk_bytes,
                           uint64_t logical_bytes,
                           FILETIME last_write_utc) {
    if (g->files_len == g->files_cap) {
        size_t new_cap = (g->files_cap == 0) ? 64 : (g->files_cap * 2);
        DL_ScanFile *nb = (DL_ScanFile *)realloc(g->files, new_cap * sizeof(DL_ScanFile));
        if (!nb) {
            return false;
        }
        g->files = nb;
        g->files_cap = new_cap;
    }

    DL_ScanFile f;
    f.path = dup_wstr(canon_path);
    if (!f.path) {
        return false;
    }
    f.disk_bytes     = disk_bytes;
    f.logical_bytes  = logical_bytes;
    f.last_write_utc = last_write_utc;

    g->files[g->files_len++] = f;
    g->file_count++;
    g->disk_bytes    += disk_bytes;
    g->logical_bytes += logical_bytes;
    return true;
}

static DL_ScanGroup *result_add_group(DL_ScanResult *res,
                                      DL_CategoryId cat,
                                      DL_RiskLevel risk,
                                      bool checked_default,
                                      bool is_info_only,
                                      uint32_t app_flag,
                                      const wchar_t *title,
                                      const wchar_t *desc,
                                      const wchar_t *copy_cmd,
                                      const wchar_t *source_folder) {
    if (res->groups_len == res->groups_cap) {
        size_t new_cap = (res->groups_cap == 0) ? 16 : (res->groups_cap * 2);
        DL_ScanGroup *nb = (DL_ScanGroup *)realloc(res->groups, new_cap * sizeof(DL_ScanGroup));
        if (!nb) {
            return NULL;
        }
        res->groups = nb;
        res->groups_cap = new_cap;
    }

    DL_ScanGroup *g = &res->groups[res->groups_len++];
    memset(g, 0, sizeof(*g));
    g->category        = cat;
    g->risk            = risk;
    g->checked_default = checked_default;
    g->is_info_only    = is_info_only;
    g->app_flag        = app_flag;
    g->title           = dup_wstr(title);
    g->plain_desc      = dup_wstr(desc);
    g->copy_command    = dup_wstr(copy_cmd);
    g->source_folder   = dup_wstr(source_folder);
    return g;
}

static void group_free(DL_ScanGroup *g) {
    if (!g) {
        return;
    }
    free(g->title);
    free(g->plain_desc);
    free(g->copy_command);
    free(g->source_folder);
    for (size_t i = 0; i < g->files_len; i++) {
        free(g->files[i].path);
    }
    free(g->files);
    memset(g, 0, sizeof(*g));
}

void dl_scan_result_free(DL_ScanResult *res) {
    if (!res) {
        return;
    }
    for (size_t i = 0; i < res->groups_len; i++) {
        group_free(&res->groups[i]);
    }
    free(res->groups);
    memset(res, 0, sizeof(*res));
}

static int cmp_scan_file_desc(const void *a, const void *b) {
    const DL_ScanFile *fa = (const DL_ScanFile *)a;
    const DL_ScanFile *fb = (const DL_ScanFile *)b;
    if (fb->disk_bytes > fa->disk_bytes) return 1;
    if (fb->disk_bytes < fa->disk_bytes) return -1;
    return 0;
}

void dl_scan_group_finalize(DL_ScanGroup *group) {
    if (!group || group->files_len < 2) {
        return;
    }
    qsort(group->files, group->files_len, sizeof(DL_ScanFile), cmp_scan_file_desc);
}

static void scan_dir_recursive(DL_ScanGroup *group,
                               const wchar_t *canon_dir,
                               const wchar_t *const *ext_filter,
                               size_t ext_count,
                               uint64_t min_bytes,
                               uint64_t min_age_days,
                               const DL_ScanOptions *opts,
                               const DL_SafetyContext *sctx,
                               FILETIME now_utc,
                               ScanState *st,
                               int depth) {
    if (depth > DL_SCAN_MAX_DEPTH || is_cancelled(opts, st)) {
        return;
    }
    if (is_excluded_path(canon_dir, opts)) {
        return;
    }

    size_t dlen = wcslen(canon_dir);
    size_t ext_cap = dlen + 16;
    wchar_t *ext_pattern = (wchar_t *)malloc(ext_cap * sizeof(wchar_t));
    if (!ext_pattern) {
        return;
    }
    if (!dl_path_to_extended_w(canon_dir, ext_pattern, ext_cap)) {
        free(ext_pattern);
        return;
    }
    if (ext_pattern[wcslen(ext_pattern) - 1] != L'\\') {
        dl_wcs_append(ext_pattern, ext_cap, L"\\");
    }
    dl_wcs_append(ext_pattern, ext_cap, L"*");

    WIN32_FIND_DATAW ffd;
    HANDLE hFind = FindFirstFileExW(ext_pattern, FindExInfoBasic, &ffd,
                                    FindExSearchNameMatch, NULL,
                                    FIND_FIRST_EX_LARGE_FETCH);
    free(ext_pattern);

    if (hFind == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        if (err == ERROR_ACCESS_DENIED) {
            group->skipped_count++;
        }
        return;
    }

    do {
        if (is_cancelled(opts, st)) {
            break;
        }
        if (is_dot_or_dotdot(ffd.cFileName)) {
            continue;
        }

        size_t name_len = wcslen(ffd.cFileName);
        size_t child_cap = dlen + name_len + 8;
        wchar_t *child_canon = (wchar_t *)malloc(child_cap * sizeof(wchar_t));
        if (!child_canon) {
            continue;
        }

        bool built = dl_wcs_copy(child_canon, child_cap, canon_dir);
        if (built && child_canon[wcslen(child_canon) - 1] != L'\\') {
            built = dl_wcs_append(child_canon, child_cap, L"\\");
        }
        if (built) {
            built = dl_wcs_append(child_canon, child_cap, ffd.cFileName);
        }
        if (!built) {
            free(child_canon);
            continue;
        }

        DWORD attrs = ffd.dwFileAttributes;

        /* Skip ALL reparse points (symlinks, junctions, OneDrive links). */
        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) {
            group->skipped_count++;
            free(child_canon);
            continue;
        }

        if (attrs & FILE_ATTRIBUTE_DIRECTORY) {
            /* Do not descend into excluded or hard-denied folders. */
            if (!is_excluded_path(child_canon, opts) &&
                dl_safety_check_move_path_w(child_canon, sctx) == DL_SAFE_OK) {
                scan_dir_recursive(group, child_canon, ext_filter, ext_count,
                                   min_bytes, min_age_days, opts, sctx,
                                   now_utc, st, depth + 1);
            }
            free(child_canon);
            continue;
        }

        if (is_excluded_path(child_canon, opts)) {
            free(child_canon);
            continue;
        }

        uint64_t logical = logical_size_from_ffd(&ffd);

        /* Never touch or hydrate cloud placeholder files. */
        if (is_cloud_placeholder_attr(attrs)) {
            group->skipped_count++;
            group->skipped_bytes += logical;
            free(child_canon);
            continue;
        }

        /* Extension / size / age filters. */
        if (!matches_extension(child_canon, ext_filter, ext_count)) {
            free(child_canon);
            continue;
        }
        if (min_bytes > 0 && logical < min_bytes) {
            free(child_canon);
            continue;
        }
        if (min_age_days > 0) {
            uint64_t age = dl_filetime_age_days(ffd.ftLastWriteTime, now_utc);
            if (age < min_age_days) {
                free(child_canon);
                continue;
            }
        }

        /* Defense-in-depth safety deny-list check (enforced again in move engine). */
        if (dl_safety_check_move_path_w(child_canon, sctx) != DL_SAFE_OK) {
            group->skipped_count++;
            group->skipped_bytes += logical;
            free(child_canon);
            continue;
        }

        uint64_t disk_bytes = logical;
        if (attrs & (FILE_ATTRIBUTE_SPARSE_FILE | FILE_ATTRIBUTE_COMPRESSED)) {
            size_t ext_fc = child_cap + 8;
            wchar_t *ext_file = (wchar_t *)malloc(ext_fc * sizeof(wchar_t));
            if (ext_file) {
                if (dl_path_to_extended_w(child_canon, ext_file, ext_fc)) {
                    disk_bytes = actual_disk_size(ext_file, &ffd);
                }
                free(ext_file);
            }
        }

        /* Re-check min_bytes against actual disk size (don't flag sparse 0-MB files!). */
        if (min_bytes > 0 && disk_bytes < min_bytes) {
            free(child_canon);
            continue;
        }

        group_add_file(group, child_canon, disk_bytes, logical, ffd.ftLastWriteTime);

        st->files_seen++;
        st->bytes_seen += disk_bytes;
        if (opts && opts->progress_fn && (st->files_seen % DL_PROGRESS_EVERY_N_FILES) == 0) {
            opts->progress_fn(canon_dir, st->files_seen, st->bytes_seen, opts->progress_ctx);
        }

        free(child_canon);
    } while (FindNextFileW(hFind, &ffd));

    FindClose(hFind);
}

static bool dir_exists_w(const wchar_t *path) {
    DWORD attrs = GetFileAttributesW(path);
    return attrs != INVALID_FILE_ATTRIBUTES &&
           (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
           (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

static bool is_chromium_profile_name(const wchar_t *name) {
    if (CompareStringOrdinal(name, -1, L"Default", -1, TRUE) == CSTR_EQUAL ||
        CompareStringOrdinal(name, -1, L"Guest Profile", -1, TRUE) == CSTR_EQUAL) {
        return true;
    }
    const wchar_t *pfx = L"Profile ";
    size_t plen = wcslen(pfx);
    if (wcslen(name) > plen &&
        CompareStringOrdinal(name, (int)plen, pfx, (int)plen, TRUE) == CSTR_EQUAL) {
        return true;
    }
    return false;
}

bool dl_scan_collect_dir_to_group(DL_ScanGroup *group,
                                  const wchar_t *dir_path,
                                  const wchar_t *const *ext_filter,
                                  size_t ext_count,
                                  uint64_t min_bytes,
                                  uint64_t min_age_days,
                                  const DL_ScanOptions *opts,
                                  const DL_SafetyContext *sctx,
                                  FILETIME now_utc) {
    if (!group || !dir_path || dir_path[0] == L'\0') {
        return false;
    }
    wchar_t canon[4096];
    if (!dl_path_canonicalize_w(dir_path, canon, 4096)) {
        return false;
    }
    if (!dir_exists_w(canon)) {
        return false;
    }
    ScanState st = {0, 0, false};
    scan_dir_recursive(group, canon, ext_filter, ext_count,
                       min_bytes, min_age_days, opts, sctx,
                       now_utc, &st, 0);
    return !st.cancelled;
}

static bool collect_dir_with_state(DL_ScanGroup *group,
                                   const wchar_t *dir_path,
                                   const wchar_t *const *ext_filter,
                                   size_t ext_count,
                                   uint64_t min_bytes,
                                   uint64_t min_age_days,
                                   const DL_ScanOptions *opts,
                                   const DL_SafetyContext *sctx,
                                   FILETIME now_utc,
                                   ScanState *st) {
    if (!dir_path || dir_path[0] == L'\0') {
        return false;
    }
    wchar_t canon[4096];
    if (!dl_path_canonicalize_w(dir_path, canon, 4096) || !dir_exists_w(canon)) {
        return false;
    }
    scan_dir_recursive(group, canon, ext_filter, ext_count,
                       min_bytes, min_age_days, opts, sctx,
                       now_utc, st, 0);
    return true;
}

static bool scan_chromium_internal(DL_ScanGroup *group,
                                   const wchar_t *user_data_dir,
                                   const DL_ScanOptions *opts,
                                   const DL_SafetyContext *sctx,
                                   FILETIME now_utc,
                                   ScanState *st) {
    wchar_t canon_root[4096];
    if (!dl_path_canonicalize_w(user_data_dir, canon_root, 4096) || !dir_exists_w(canon_root)) {
        return false;
    }

    wchar_t pattern[4120];
    if (!dl_wcs_copy(pattern, 4120, canon_root) ||
        !dl_wcs_append(pattern, 4120, L"\\*")) {
        return false;
    }

    WIN32_FIND_DATAW ffd;
    HANDLE hFind = FindFirstFileExW(pattern, FindExInfoBasic, &ffd,
                                    FindExSearchNameMatch, NULL,
                                    FIND_FIRST_EX_LARGE_FETCH);
    if (hFind == INVALID_HANDLE_VALUE) {
        return false;
    }

    /* ONLY actual cache subdirectories. Never cookies, logins, history, IndexedDB, SW. */
    static const wchar_t *const kCacheRelDirs[] = {
        L"Cache",
        L"Code Cache",
        L"GPUCache"
    };
    const size_t kCacheCount = sizeof(kCacheRelDirs) / sizeof(kCacheRelDirs[0]);

    do {
        if (is_cancelled(opts, st)) {
            break;
        }
        if (is_dot_or_dotdot(ffd.cFileName)) {
            continue;
        }
        if (!(ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
            (ffd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
            continue;
        }
        if (!is_chromium_profile_name(ffd.cFileName)) {
            continue;
        }

        for (size_t i = 0; i < kCacheCount; i++) {
            wchar_t sub[4200];
            if (dl_wcs_copy(sub, 4200, canon_root) &&
                dl_wcs_append(sub, 4200, L"\\") &&
                dl_wcs_append(sub, 4200, ffd.cFileName) &&
                dl_wcs_append(sub, 4200, L"\\") &&
                dl_wcs_append(sub, 4200, kCacheRelDirs[i]) &&
                dir_exists_w(sub)) {
                collect_dir_with_state(group, sub, NULL, 0, 0, 0, opts, sctx, now_utc, st);
            }
        }
    } while (FindNextFileW(hFind, &ffd));

    FindClose(hFind);
    return !st->cancelled;
}

bool dl_scan_chromium_user_data_to_group(DL_ScanGroup *group,
                                         const wchar_t *user_data_dir,
                                         const DL_ScanOptions *opts,
                                         const DL_SafetyContext *sctx,
                                         FILETIME now_utc) {
    ScanState st = {0, 0, false};
    return scan_chromium_internal(group, user_data_dir, opts, sctx, now_utc, &st);
}

static void scan_firefox_profiles_internal(DL_ScanGroup *group,
                                           const wchar_t *profiles_dir,
                                           const DL_ScanOptions *opts,
                                           const DL_SafetyContext *sctx,
                                           FILETIME now_utc,
                                           ScanState *st) {
    wchar_t canon_root[4096];
    if (!dl_path_canonicalize_w(profiles_dir, canon_root, 4096) || !dir_exists_w(canon_root)) {
        return;
    }
    wchar_t pattern[4120];
    if (!dl_wcs_copy(pattern, 4120, canon_root) ||
        !dl_wcs_append(pattern, 4120, L"\\*")) {
        return;
    }

    WIN32_FIND_DATAW ffd;
    HANDLE hFind = FindFirstFileExW(pattern, FindExInfoBasic, &ffd,
                                    FindExSearchNameMatch, NULL,
                                    FIND_FIRST_EX_LARGE_FETCH);
    if (hFind == INVALID_HANDLE_VALUE) {
        return;
    }

    do {
        if (is_cancelled(opts, st)) {
            break;
        }
        if (is_dot_or_dotdot(ffd.cFileName)) {
            continue;
        }
        if (!(ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
            (ffd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
            continue;
        }
        wchar_t sub[4200];
        if (dl_wcs_copy(sub, 4200, canon_root) &&
            dl_wcs_append(sub, 4200, L"\\") &&
            dl_wcs_append(sub, 4200, ffd.cFileName) &&
            dl_wcs_append(sub, 4200, L"\\cache2") &&
            dir_exists_w(sub)) {
            collect_dir_with_state(group, sub, NULL, 0, 0, 0, opts, sctx, now_utc, st);
        }
    } while (FindNextFileW(hFind, &ffd));

    FindClose(hFind);
}

static bool get_single_file_size_fast(const wchar_t *path, uint64_t *out_bytes) {
    if (out_bytes) *out_bytes = 0;
    WIN32_FIND_DATAW ffd;
    HANDLE h = FindFirstFileW(path, &ffd);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    FindClose(h);
    if (out_bytes) {
        *out_bytes = logical_size_from_ffd(&ffd);
    }
    return true;
}

static void add_info_row_if_present(DL_ScanResult *res,
                                    DL_CategoryId cat,
                                    const wchar_t *title,
                                    const wchar_t *desc,
                                    const wchar_t *copy_cmd,
                                    const wchar_t *path,
                                    bool check_file_size,
                                    bool is_dir_presence) {
    uint64_t size = 0;
    bool present = false;

    if (check_file_size) {
        present = get_single_file_size_fast(path, &size);
    } else if (is_dir_presence) {
        present = dir_exists_w(path);
    }

    if (!present) {
        return;
    }

    DL_ScanGroup *g = result_add_group(res, cat, DL_RISK_INFO,
                                       false, true, DL_APP_NONE,
                                       title, desc, copy_cmd, path);
    if (!g) {
        return;
    }
    g->disk_bytes    = size;
    g->logical_bytes = size;
    g->file_count    = check_file_size ? 1 : 0;
}

static void find_vhdx_info(DL_ScanResult *res, const wchar_t *local_app_data) {
    static const wchar_t *const kBases[] = {
        L"\\Packages",
        L"\\Docker\\wsl"
    };
    uint64_t total_vhdx = 0;
    uint64_t count = 0;
    wchar_t first_path[1024] = {0};

    for (size_t i = 0; i < 2; i++) {
        wchar_t base[1024];
        if (!dl_wcs_copy(base, 1024, local_app_data) ||
            !dl_wcs_append(base, 1024, kBases[i]) ||
            !dir_exists_w(base)) {
            continue;
        }
        /* Shallow check (depth <= 2) for ext4.vhdx / docker_data.vhdx to stay fast. */
        wchar_t pat[1040];
        if (!dl_wcs_copy(pat, 1040, base) || !dl_wcs_append(pat, 1040, L"\\*")) {
            continue;
        }
        WIN32_FIND_DATAW f1;
        HANDLE h1 = FindFirstFileExW(pat, FindExInfoBasic, &f1, FindExSearchNameMatch, NULL, 0);
        if (h1 == INVALID_HANDLE_VALUE) {
            continue;
        }
        do {
            if (is_dot_or_dotdot(f1.cFileName) ||
                !(f1.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
                (f1.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
                continue;
            }
            wchar_t sub[1200];
            if (!dl_wcs_copy(sub, 1200, base) || !dl_wcs_append(sub, 1200, L"\\") ||
                !dl_wcs_append(sub, 1200, f1.cFileName)) {
                continue;
            }
            static const wchar_t *const kCandidates[] = {
                L"\\LocalState\\ext4.vhdx",
                L"\\ext4.vhdx",
                L"\\docker_data.vhdx"
            };
            for (size_t c = 0; c < 3; c++) {
                wchar_t vhdx[1300];
                if (dl_wcs_copy(vhdx, 1300, sub) && dl_wcs_append(vhdx, 1300, kCandidates[c])) {
                    uint64_t sz = 0;
                    if (get_single_file_size_fast(vhdx, &sz) && sz > 0) {
                        if (first_path[0] == L'\0') {
                            dl_wcs_copy(first_path, 1024, sub);
                        }
                        total_vhdx += sz;
                        count++;
                    }
                }
            }
        } while (FindNextFileW(h1, &f1));
        FindClose(h1);
    }

    if (count > 0) {
        DL_ScanGroup *g = result_add_group(res, DL_CAT_INFO_WSL_DOCKER, DL_RISK_INFO,
                                           false, true, DL_APP_NONE,
                                           DL_STR_INFO_WSL_DOCKER_TITLE,
                                           DL_STR_INFO_WSL_DOCKER_DESC,
                                           DL_STR_INFO_WSL_DOCKER_CMD,
                                           first_path);
        if (g) {
            g->disk_bytes    = total_vhdx;
            g->logical_bytes = total_vhdx;
            g->file_count    = count;
        }
    }
}

void dl_scan_options_init_defaults(DL_ScanOptions *opts, DL_ScanMode mode) {
    if (!opts) {
        return;
    }
    memset(opts, 0, sizeof(*opts));
    opts->mode               = mode;
    opts->custom_mask        = DL_CUSTOM_ALL;
    opts->old_installer_days = DL_DEFAULT_OLD_INSTALLER_DAYS;
    opts->large_file_bytes   = DL_DEFAULT_LARGE_FILE_BYTES;
    opts->large_file_days    = DL_DEFAULT_LARGE_FILE_DAYS;
}

static bool env_dir(const wchar_t *name, wchar_t *buf, size_t cap) {
    buf[0] = L'\0';
    DWORD n = GetEnvironmentVariableW(name, buf, (DWORD)cap);
    return n > 0 && n < cap;
}

/* Resolve redirected Windows personal folders (e.g. Downloads moved to D:\Downloads)
 * with graceful fallback to %USERPROFILE%\<fallback_sub>. */
static bool resolve_known_folder(const KNOWNFOLDERID *rfid,
                                 const wchar_t *user_prof,
                                 const wchar_t *fallback_sub,
                                 wchar_t *out, size_t out_cap) {
    out[0] = L'\0';
    PWSTR kp = NULL;
    if (SUCCEEDED(SHGetKnownFolderPath(rfid, 0, NULL, &kp)) && kp) {
        bool ok = dl_wcs_copy(out, out_cap, kp);
        CoTaskMemFree(kp);
        if (ok && out[0] != L'\0') {
            return true;
        }
    }
    if (user_prof && user_prof[0] != L'\0' && fallback_sub) {
        return dl_wcs_copy(out, out_cap, user_prof) &&
               dl_wcs_append(out, out_cap, fallback_sub);
    }
    return false;
}

static bool want_group(const DL_ScanOptions *opts, uint32_t custom_bit, bool in_light) {
    if (opts->mode == DL_MODE_LIGHT) {
        return in_light;
    }
    if (opts->mode == DL_MODE_DEEP) {
        return true;
    }
    return (opts->custom_mask & custom_bit) != 0;
}

static void add_browser_group(DL_ScanResult *res,
                              const wchar_t *name,
                              uint32_t app_bit,
                              const wchar_t *user_data_path,
                              bool is_firefox,
                              uint32_t running_mask,
                              const DL_ScanOptions *opts,
                              const DL_SafetyContext *sctx,
                              FILETIME now_utc,
                              ScanState *st) {
    if (!dir_exists_w(user_data_path)) {
        return;
    }
    bool running = (running_mask & app_bit) != 0;
    wchar_t *title = dup_wfmt(running ? DL_STR_CAT_BROWSER_IN_USE_FMT : DL_STR_CAT_BROWSER_TITLE_FMT, name);
    const wchar_t *desc = running ? DL_STR_CAT_BROWSER_IN_USE_DESC : DL_STR_CAT_BROWSER_DESC;

    DL_ScanGroup *g = result_add_group(res, DL_CAT_BROWSER_CACHE,
                                       running ? DL_RISK_IN_USE : DL_RISK_SAFE,
                                       !running, false, app_bit,
                                       title ? title : name, desc, NULL, user_data_path);
    free(title);
    if (!g) {
        return;
    }
    if (is_firefox) {
        scan_firefox_profiles_internal(g, user_data_path, opts, sctx, now_utc, st);
    } else {
        scan_chromium_internal(g, user_data_path, opts, sctx, now_utc, st);
    }
    dl_scan_group_finalize(g);
    /* Drop empty browser rows so the UI stays crisp. */
    if (g->file_count == 0 && g->skipped_count == 0) {
        group_free(g);
        res->groups_len--;
    }
}

static void add_app_cache_group(DL_ScanResult *res,
                                const wchar_t *name,
                                uint32_t app_bit,
                                const wchar_t *const *paths,
                                size_t path_count,
                                uint32_t running_mask,
                                const DL_ScanOptions *opts,
                                const DL_SafetyContext *sctx,
                                FILETIME now_utc,
                                ScanState *st) {
    bool any_exists = false;
    const wchar_t *first_existing = NULL;
    for (size_t i = 0; i < path_count; i++) {
        if (paths[i] && dir_exists_w(paths[i])) {
            any_exists = true;
            if (!first_existing) first_existing = paths[i];
        }
    }
    if (!any_exists) {
        return;
    }

    bool running = (running_mask & app_bit) != 0;
    wchar_t *title = dup_wfmt(running ? DL_STR_CAT_APP_CACHE_IN_USE_FMT : DL_STR_CAT_APP_CACHE_TITLE_FMT, name);
    const wchar_t *desc = running ? DL_STR_CAT_APP_CACHE_IN_USE_DESC : DL_STR_CAT_APP_CACHE_DESC;

    DL_ScanGroup *g = result_add_group(res, DL_CAT_APP_CACHE,
                                       running ? DL_RISK_IN_USE : DL_RISK_SAFE,
                                       !running, false, app_bit,
                                       title ? title : name, desc, NULL, first_existing);
    free(title);
    if (!g) {
        return;
    }
    for (size_t i = 0; i < path_count; i++) {
        if (paths[i] && dir_exists_w(paths[i])) {
            collect_dir_with_state(g, paths[i], NULL, 0, 0, 0, opts, sctx, now_utc, st);
        }
    }
    dl_scan_group_finalize(g);
    if (g->file_count == 0 && g->skipped_count == 0) {
        group_free(g);
        res->groups_len--;
    }
}

bool dl_scan_run(const DL_ScanOptions *opts, DL_ScanResult *out_result) {
    if (!opts || !out_result) {
        return false;
    }
    memset(out_result, 0, sizeof(*out_result));

    ULONGLONG t_start = GetTickCount64();

    FILETIME now_utc = opts->now_utc;
    if (now_utc.dwHighDateTime == 0 && now_utc.dwLowDateTime == 0) {
        GetSystemTimeAsFileTime(&now_utc);
    }

    DL_SafetyContext live_ctx;
    wchar_t win_buf[MAX_PATH] = {0}, pf_buf[MAX_PATH] = {0}, pfx86_buf[MAX_PATH] = {0};
    wchar_t pd_buf[MAX_PATH] = {0}, users_buf[MAX_PATH] = {0}, cur_user_buf[MAX_PATH] = {0};
    wchar_t od_buf[MAX_PATH] = {0}, odc_buf[MAX_PATH] = {0};

    const DL_SafetyContext *sctx = opts->safety_ctx;
    bool elevated = dl_is_elevated();
    if (!sctx) {
        dl_safety_init_live_context(&live_ctx, win_buf, pf_buf, pfx86_buf, pd_buf,
                                    users_buf, cur_user_buf, od_buf, odc_buf, MAX_PATH);
        live_ctx.allow_admin_sys_caches = elevated;
        sctx = &live_ctx;
    }

    uint32_t running = opts->use_running_override
                           ? opts->running_mask_override
                           : dl_detect_running_apps();
    out_result->running_mask = running;

    wchar_t local_app[MAX_PATH] = {0};
    wchar_t roam_app[MAX_PATH]  = {0};
    wchar_t user_prof[MAX_PATH] = {0};
    wchar_t temp_dir[MAX_PATH]  = {0};
    wchar_t sys_drive[16]       = {0};

    env_dir(L"LOCALAPPDATA", local_app, MAX_PATH);
    env_dir(L"APPDATA", roam_app, MAX_PATH);
    env_dir(L"USERPROFILE", user_prof, MAX_PATH);
    env_dir(L"TEMP", temp_dir, MAX_PATH);
    env_dir(L"SystemDrive", sys_drive, 16);

    ScanState st = {0, 0, false};

    /* 1. User Temp Files (Light/Deep/Custom) */
    if (!is_cancelled(opts, &st) && want_group(opts, DL_CUSTOM_TEMP, true) && temp_dir[0]) {
        DL_ScanGroup *g = result_add_group(out_result, DL_CAT_USER_TEMP, DL_RISK_SAFE,
                                           true, false, DL_APP_NONE,
                                           DL_STR_CAT_USER_TEMP_TITLE,
                                           DL_STR_CAT_USER_TEMP_DESC,
                                           NULL, temp_dir);
        if (g) {
            collect_dir_with_state(g, temp_dir, NULL, 0, 0, 0, opts, sctx, now_utc, &st);
            dl_scan_group_finalize(g);
            if (g->file_count == 0 && g->skipped_count == 0) {
                group_free(g);
                out_result->groups_len--;
            }
        }
    }

    /* 2. Browser Caches — only actual Cache/Code Cache/GPUCache/cache2 (Light/Deep/Custom) */
    if (!is_cancelled(opts, &st) && want_group(opts, DL_CUSTOM_CACHES, true) && local_app[0]) {
        wchar_t p[512];

        if (dl_wcs_copy(p, 512, local_app) && dl_wcs_append(p, 512, L"\\Google\\Chrome\\User Data"))
            add_browser_group(out_result, L"Chrome", DL_APP_CHROME, p, false, running, opts, sctx, now_utc, &st);
        if (!is_cancelled(opts, &st) && dl_wcs_copy(p, 512, local_app) && dl_wcs_append(p, 512, L"\\Microsoft\\Edge\\User Data"))
            add_browser_group(out_result, L"Edge", DL_APP_EDGE, p, false, running, opts, sctx, now_utc, &st);
        if (!is_cancelled(opts, &st) && dl_wcs_copy(p, 512, local_app) && dl_wcs_append(p, 512, L"\\BraveSoftware\\Brave-Browser\\User Data"))
            add_browser_group(out_result, L"Brave", DL_APP_BRAVE, p, false, running, opts, sctx, now_utc, &st);
        if (!is_cancelled(opts, &st) && dl_wcs_copy(p, 512, local_app) && dl_wcs_append(p, 512, L"\\Vivaldi\\User Data"))
            add_browser_group(out_result, L"Vivaldi", DL_APP_VIVALDI, p, false, running, opts, sctx, now_utc, &st);
        if (!is_cancelled(opts, &st) && roam_app[0] && dl_wcs_copy(p, 512, roam_app) && dl_wcs_append(p, 512, L"\\Opera Software\\Opera Stable"))
            add_browser_group(out_result, L"Opera", DL_APP_OPERA, p, false, running, opts, sctx, now_utc, &st);
        if (!is_cancelled(opts, &st) && dl_wcs_copy(p, 512, local_app) && dl_wcs_append(p, 512, L"\\Mozilla\\Firefox\\Profiles"))
            add_browser_group(out_result, L"Firefox", DL_APP_FIREFOX, p, true, running, opts, sctx, now_utc, &st);
    }

    /* 3. App Caches (Discord, Steam, Spotify) — only when closed */
    if (!is_cancelled(opts, &st) && want_group(opts, DL_CUSTOM_CACHES, true)) {
        if (roam_app[0]) {
            wchar_t d1[512], d2[512], d3[512];
            dl_wcs_copy(d1, 512, roam_app); dl_wcs_append(d1, 512, L"\\discord\\Cache");
            dl_wcs_copy(d2, 512, roam_app); dl_wcs_append(d2, 512, L"\\discord\\Code Cache");
            dl_wcs_copy(d3, 512, roam_app); dl_wcs_append(d3, 512, L"\\discord\\GPUCache");
            const wchar_t *dpaths[3] = { d1, d2, d3 };
            add_app_cache_group(out_result, L"Discord", DL_APP_DISCORD, dpaths, 3, running, opts, sctx, now_utc, &st);
        }
        if (!is_cancelled(opts, &st) && local_app[0]) {
            wchar_t s1[512];
            dl_wcs_copy(s1, 512, local_app); dl_wcs_append(s1, 512, L"\\Steam\\htmlcache");
            const wchar_t *spaths[1] = { s1 };
            add_app_cache_group(out_result, L"Steam", DL_APP_STEAM, spaths, 1, running, opts, sctx, now_utc, &st);

            wchar_t sp1[512], sp2[512];
            dl_wcs_copy(sp1, 512, local_app); dl_wcs_append(sp1, 512, L"\\Spotify\\Data");
            dl_wcs_copy(sp2, 512, local_app); dl_wcs_append(sp2, 512, L"\\Spotify\\Browser\\Cache");
            const wchar_t *sppaths[2] = { sp1, sp2 };
            add_app_cache_group(out_result, L"Spotify", DL_APP_SPOTIFY, sppaths, 2, running, opts, sctx, now_utc, &st);
        }
    }

    /* 4. App Crash Dumps & Thumbnail Cache (Light/Deep/Custom) */
    if (!is_cancelled(opts, &st) && want_group(opts, DL_CUSTOM_DUMPS, true) && local_app[0]) {
        wchar_t dumps[512];
        if (dl_wcs_copy(dumps, 512, local_app) && dl_wcs_append(dumps, 512, L"\\CrashDumps") &&
            dir_exists_w(dumps)) {
            DL_ScanGroup *g = result_add_group(out_result, DL_CAT_CRASH_DUMPS, DL_RISK_SAFE,
                                               true, false, DL_APP_NONE,
                                               DL_STR_CAT_CRASH_DUMPS_TITLE,
                                               DL_STR_CAT_CRASH_DUMPS_DESC,
                                               NULL, dumps);
            if (g) {
                collect_dir_with_state(g, dumps, NULL, 0, 0, 0, opts, sctx, now_utc, &st);
                dl_scan_group_finalize(g);
                if (g->file_count == 0 && g->skipped_count == 0) {
                    group_free(g);
                    out_result->groups_len--;
                }
            }
        }
    }

    /* 4b. Admin-only system caches (ONLY when running elevated!) */
    if (!is_cancelled(opts, &st) && elevated && want_group(opts, DL_CUSTOM_TEMP, true) &&
        sctx->windows_dir && sctx->windows_dir[0]) {
        struct { DL_CategoryId cat; const wchar_t *rel; const wchar_t *title; const wchar_t *desc; } kSysCaches[3] = {
            { DL_CAT_WIN_TEMP,  L"\\Temp",                           DL_STR_CAT_WIN_TEMP_TITLE,  DL_STR_CAT_WIN_TEMP_DESC },
            { DL_CAT_WU_CACHE,  L"\\SoftwareDistribution\\Download", DL_STR_CAT_WU_CACHE_TITLE,  DL_STR_CAT_WU_CACHE_DESC },
            { DL_CAT_MINIDUMP,  L"\\Minidump",                       DL_STR_CAT_MINIDUMP_TITLE,  DL_STR_CAT_MINIDUMP_DESC }
        };
        for (size_t i = 0; i < 3 && !is_cancelled(opts, &st); i++) {
            wchar_t sp[512];
            if (dl_wcs_copy(sp, 512, sctx->windows_dir) && dl_wcs_append(sp, 512, kSysCaches[i].rel) &&
                dir_exists_w(sp)) {
                DL_ScanGroup *g = result_add_group(out_result, kSysCaches[i].cat, DL_RISK_SAFE,
                                                   true, false, DL_APP_NONE,
                                                   kSysCaches[i].title, kSysCaches[i].desc, NULL, sp);
                if (g) {
                    collect_dir_with_state(g, sp, NULL, 0, 0, 0, opts, sctx, now_utc, &st);
                    dl_scan_group_finalize(g);
                    if (g->file_count == 0 && g->skipped_count == 0) {
                        group_free(g);
                        out_result->groups_len--;
                    }
                }
            }
        }
    }

    /* 5. Old Installers in Downloads (Known Folder aware — handles D:\Downloads redirection!) */
    if (!is_cancelled(opts, &st) && want_group(opts, DL_CUSTOM_INSTALLERS, false)) {
        wchar_t downloads[512];
        if (resolve_known_folder(&FOLDERID_Downloads, user_prof, L"\\Downloads", downloads, 512) &&
            dir_exists_w(downloads)) {
            static const wchar_t *const kInstExts[] = { L".exe", L".msi", L".msix" };
            DL_ScanGroup *g = result_add_group(out_result, DL_CAT_OLD_INSTALLERS, DL_RISK_CHECK,
                                               false, false, DL_APP_NONE,
                                               DL_STR_CAT_INSTALLERS_TITLE,
                                               DL_STR_CAT_INSTALLERS_DESC,
                                               NULL, downloads);
            if (g) {
                collect_dir_with_state(g, downloads, kInstExts, 3,
                                       0, opts->old_installer_days,
                                       opts, sctx, now_utc, &st);
                dl_scan_group_finalize(g);
                if (g->file_count == 0 && g->skipped_count == 0) {
                    group_free(g);
                    out_result->groups_len--;
                }
            }
        }
    }

    /* 6. Large Old Files in personal folders (Known Folder aware, deduplicated) */
    if (!is_cancelled(opts, &st) && want_group(opts, DL_CUSTOM_LARGE_OLD, false)) {
        const KNOWNFOLDERID *kFolderIds[6] = {
            &FOLDERID_Downloads, &FOLDERID_Documents, &FOLDERID_Desktop,
            &FOLDERID_Videos, &FOLDERID_Pictures, &FOLDERID_Music
        };
        static const wchar_t *const kPersonalSubs[6] = {
            L"\\Downloads", L"\\Documents", L"\\Desktop", L"\\Videos", L"\\Pictures", L"\\Music"
        };
        wchar_t resolved[6][512];
        size_t res_count = 0;
        DL_ScanGroup *g = result_add_group(out_result, DL_CAT_LARGE_OLD_FILES, DL_RISK_CHECK,
                                           false, false, DL_APP_NONE,
                                           DL_STR_CAT_LARGE_OLD_TITLE,
                                           DL_STR_CAT_LARGE_OLD_DESC,
                                           NULL, user_prof);
        if (g) {
            for (size_t i = 0; i < 6 && !is_cancelled(opts, &st); i++) {
                wchar_t sub[512];
                if (!resolve_known_folder(kFolderIds[i], user_prof, kPersonalSubs[i], sub, 512) ||
                    !dir_exists_w(sub)) {
                    continue;
                }
                bool dup = false;
                for (size_t k = 0; k < res_count; k++) {
                    if (CompareStringOrdinal(resolved[k], -1, sub, -1, TRUE) == CSTR_EQUAL) {
                        dup = true;
                        break;
                    }
                }
                if (dup) continue;
                dl_wcs_copy(resolved[res_count++], 512, sub);
                collect_dir_with_state(g, sub, NULL, 0,
                                       opts->large_file_bytes, opts->large_file_days,
                                       opts, sctx, now_utc, &st);
            }
            dl_scan_group_finalize(g);
            if (g->file_count == 0 && g->skipped_count == 0) {
                group_free(g);
                out_result->groups_len--;
            }
        }
    }

    /* 6b. Exact Duplicates in personal folders (Deep/Custom, unchecked by default). */
    if (!is_cancelled(opts, &st) && want_group(opts, DL_CUSTOM_DUPLICATES, false)) {
        const KNOWNFOLDERID *kDupIds[6] = {
            &FOLDERID_Downloads, &FOLDERID_Documents, &FOLDERID_Desktop,
            &FOLDERID_Videos, &FOLDERID_Pictures, &FOLDERID_Music
        };
        static const wchar_t *const kDupSubs[6] = {
            L"\\Downloads", L"\\Documents", L"\\Desktop", L"\\Videos", L"\\Pictures", L"\\Music"
        };
        wchar_t dup_buf[6][512];
        const wchar_t *dup_roots[6];
        size_t dup_count = 0;
        for (size_t i = 0; i < 6; i++) {
            if (!resolve_known_folder(kDupIds[i], user_prof, kDupSubs[i], dup_buf[dup_count], 512) ||
                !dir_exists_w(dup_buf[dup_count])) {
                continue;
            }
            bool dup = false;
            for (size_t k = 0; k < dup_count; k++) {
                if (CompareStringOrdinal(dup_buf[k], -1, dup_buf[dup_count], -1, TRUE) == CSTR_EQUAL) {
                    dup = true;
                    break;
                }
            }
            if (!dup) {
                dup_roots[dup_count] = dup_buf[dup_count];
                dup_count++;
            }
        }
        if (dup_count > 0) {
            DL_DupResult dres;
            /* 64 KB floor keeps duplicate scans fast & meaningful (ignores tiny config files). */
            dl_duplicates_find(dup_roots, dup_count, 64ULL * 1024ULL,
                               opts->exclude_dirs, opts->exclude_count,
                               sctx, opts->cancel_flag, &dres);
            for (size_t i = 0; i < dres.groups_len; i++) {
                const DL_DupGroup *dg = &dres.groups[i];
                if (dg->count < 2) continue;
                const wchar_t *fp = dg->files[0].path;
                const wchar_t *base = wcsrchr(fp, L'\\');
                base = base ? (base + 1) : fp;
                wchar_t title[320], extra_s[32];
                dl_format_bytes(dg->reclaimable_bytes, extra_s, 32);
                swprintf(title, 320, L"Duplicate: %ls (%zu copies, %ls extra)", base, dg->count, extra_s);
                wchar_t src_dir[512];
                dl_wcs_copy(src_dir, 512, fp);
                wchar_t *sep = wcsrchr(src_dir, L'\\');
                if (sep && sep > src_dir + 2) *sep = L'\0';

                DL_ScanGroup *g = result_add_group(out_result, DL_CAT_DUPLICATES, DL_RISK_CHECK,
                                                   false, false, DL_APP_NONE,
                                                   title, DL_STR_CAT_DUPLICATES_DESC, NULL, src_dir);
                if (g) {
                    for (size_t k = 0; k < dg->count; k++) {
                        group_add_file(g, dg->files[k].path, dg->file_size, dg->file_size,
                                       dg->files[k].last_write_utc);
                    }
                    /* Show reclaimable space (count - 1 copies) as group total?
                     * Keep file_count accurate while storing total of copies in group_add_file. */
                }
            }
            if (dres.was_cancelled) st.cancelled = true;
            dl_dup_result_free(&dres);
        }
    }

    /* 7. Read-only Windows-managed Info rows (Deep/Custom) */
    if (!is_cancelled(opts, &st) && want_group(opts, DL_CUSTOM_INFO_ROWS, false)) {
        if (sys_drive[0]) {
            wchar_t p[64];
            if (dl_wcs_copy(p, 64, sys_drive) && dl_wcs_append(p, 64, L"\\hiberfil.sys")) {
                add_info_row_if_present(out_result, DL_CAT_INFO_HIBERFIL,
                                        DL_STR_INFO_HIBERFIL_TITLE, DL_STR_INFO_HIBERFIL_DESC,
                                        DL_STR_INFO_HIBERFIL_CMD, p, true, false);
            }
            if (dl_wcs_copy(p, 64, sys_drive) && dl_wcs_append(p, 64, L"\\pagefile.sys")) {
                add_info_row_if_present(out_result, DL_CAT_INFO_PAGEFILE,
                                        DL_STR_INFO_PAGEFILE_TITLE, DL_STR_INFO_PAGEFILE_DESC,
                                        DL_STR_INFO_PAGEFILE_CMD, p, true, false);
            }
            if (dl_wcs_copy(p, 64, sys_drive) && dl_wcs_append(p, 64, L"\\Windows.old")) {
                add_info_row_if_present(out_result, DL_CAT_INFO_WINDOWS_OLD,
                                        DL_STR_INFO_WINOLD_TITLE, DL_STR_INFO_WINOLD_DESC,
                                        DL_STR_INFO_WINOLD_CMD, p, false, true);
            }
            if (dl_wcs_copy(p, 64, sys_drive) && dl_wcs_append(p, 64, L"\\Windows\\WinSxS")) {
                add_info_row_if_present(out_result, DL_CAT_INFO_WINSXS,
                                        DL_STR_INFO_WINSXS_TITLE, DL_STR_INFO_WINSXS_DESC,
                                        DL_STR_INFO_WINSXS_CMD, p, false, true);
            }
        }
        if (local_app[0]) {
            find_vhdx_info(out_result, local_app);
        }
    }

    /* Roll up top-level summary pill totals. */
    for (size_t i = 0; i < out_result->groups_len; i++) {
        const DL_ScanGroup *g = &out_result->groups[i];
        out_result->total_skipped_bytes += g->skipped_bytes;
        out_result->total_skipped_count += g->skipped_count;
        if (g->risk == DL_RISK_SAFE) {
            out_result->total_safe_bytes += g->disk_bytes;
        } else if (g->risk == DL_RISK_CHECK) {
            out_result->total_check_bytes += g->disk_bytes;
        } else if (g->risk == DL_RISK_INFO) {
            out_result->total_info_bytes += g->disk_bytes;
        }
    }

    out_result->was_cancelled    = st.cancelled;
    out_result->scan_duration_ms = (uint64_t)(GetTickCount64() - t_start);
    return true;
}
