#include "dl_quarantine.h"
#include "dl_format.h"
#include "dl_system.h"
#include "strings_en.h"

#include <sddl.h>
#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <wctype.h>

#define DL_MANIFEST_FILENAME L"manifest.tsv"
#define DL_MANIFEST_TMPNAME  L"manifest.tsv.tmp"
#define DL_README_FILENAME   L"README.txt"
#define DL_MANIFEST_HEADER   "# DiskLight Quarantine Manifest v1\r\n"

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

static bool wcs_ieq(const wchar_t *a, const wchar_t *b) {
    if (!a || !b) {
        return false;
    }
    return CompareStringOrdinal(a, -1, b, -1, TRUE) == CSTR_EQUAL;
}

uint64_t dl_unix_now_sec(void) {
    const uint64_t kEpochDiffSec = 11644473600ULL;
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    uint64_t ticks = ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
    uint64_t secs = ticks / 10000000ULL;
    return (secs > kEpochDiffSec) ? (secs - kEpochDiffSec) : 0ULL;
}

static wchar_t drive_letter_upper(const wchar_t *path) {
    if (!path || wcslen(path) < 2 || path[1] != L':') {
        return L'\0';
    }
    return (wchar_t)towupper((wint_t)path[0]);
}

bool dl_quarantine_root_for_drive(wchar_t drive_letter,
                                  const wchar_t *app_data_dir,
                                  wchar_t *out, size_t out_cap) {
    if (!out || out_cap < 8) {
        return false;
    }
    out[0] = L'\0';
    wchar_t dl = (wchar_t)towupper((wint_t)drive_letter);
    if (dl < L'A' || dl > L'Z') {
        return false;
    }

    if (app_data_dir && app_data_dir[0] != L'\0' &&
        drive_letter_upper(app_data_dir) == dl) {
        if (!dl_wcs_copy(out, out_cap, app_data_dir)) {
            return false;
        }
        size_t len = wcslen(out);
        if (len > 0 && out[len - 1] == L'\\') {
            out[len - 1] = L'\0';
        }
        return dl_wcs_append(out, out_cap, L"\\Quarantine");
    }

    int n = swprintf(out, out_cap, L"%lc:\\.DiskLight-Quarantine", dl);
    return (n > 0 && (size_t)n < out_cap);
}

bool dl_quarantine_check_free_space(const wchar_t *drive_root,
                                    uint64_t extra_bytes_needed,
                                    uint64_t *out_free_bytes) {
    uint64_t free_b = 0, total_b = 0;
    if (!dl_drive_get_space(drive_root, &free_b, &total_b)) {
        if (out_free_bytes) *out_free_bytes = 0;
        return false;
    }
    if (out_free_bytes) *out_free_bytes = free_b;
    uint64_t needed = DL_SAFETY_FREE_BUFFER_BYTES;
    if (extra_bytes_needed > UINT64_MAX - needed) {
        return false;
    }
    needed += extra_bytes_needed;
    return free_b >= needed;
}

bool dl_quarantine_is_getting_big(uint64_t total_q_bytes,
                                  uint64_t drive_free_bytes,
                                  uint64_t warn_bytes,
                                  uint64_t low_free_bytes) {
    return (warn_bytes > 0 && total_q_bytes >= warn_bytes) ||
           (low_free_bytes > 0 && drive_free_bytes < low_free_bytes);
}

/* Recursively create directories (expects canonical local path like C:\a\b\c). */
static bool create_dirs_recursive(const wchar_t *dir_path) {
    if (!dir_path || dir_path[0] == L'\0') {
        return false;
    }
    wchar_t buf[4096];
    if (!dl_wcs_copy(buf, 4096, dir_path)) {
        return false;
    }
    size_t len = wcslen(buf);
    while (len > 3 && buf[len - 1] == L'\\') {
        buf[--len] = L'\0';
    }
    DWORD attrs = GetFileAttributesW(buf);
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY)) {
        return true;
    }

    for (size_t i = 3; i < len; i++) {
        if (buf[i] == L'\\') {
            buf[i] = L'\0';
            DWORD a = GetFileAttributesW(buf);
            if (a == INVALID_FILE_ATTRIBUTES) {
                if (!CreateDirectoryW(buf, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) {
                    return false;
                }
            }
            buf[i] = L'\\';
        }
    }
    return CreateDirectoryW(buf, NULL) || GetLastError() == ERROR_ALREADY_EXISTS;
}

static bool create_parent_dirs(const wchar_t *file_path) {
    wchar_t parent[4096];
    if (!dl_wcs_copy(parent, 4096, file_path)) {
        return false;
    }
    wchar_t *sep = wcsrchr(parent, L'\\');
    if (!sep) {
        return false;
    }
    if (sep <= parent + 2) {
        return true; /* parent is drive root */
    }
    *sep = L'\0';
    return create_dirs_recursive(parent);
}

/* Restrict Quarantine directory ACL to SYSTEM, Administrators, and current user (best-effort). */
static void restrict_dir_to_current_user(const wchar_t *dir_path) {
    HANDLE token = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return;
    }
    DWORD needed = 0;
    GetTokenInformation(token, TokenUser, NULL, 0, &needed);
    if (needed == 0) {
        CloseHandle(token);
        return;
    }
    TOKEN_USER *tu = (TOKEN_USER *)malloc(needed);
    if (!tu) {
        CloseHandle(token);
        return;
    }
    if (!GetTokenInformation(token, TokenUser, tu, needed, &needed)) {
        free(tu);
        CloseHandle(token);
        return;
    }
    CloseHandle(token);

    LPWSTR sid_str = NULL;
    if (!ConvertSidToStringSidW(tu->User.Sid, &sid_str)) {
        free(tu);
        return;
    }
    free(tu);

    wchar_t sddl[512];
    int n = swprintf(sddl, 512,
                     L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;%ls)", sid_str);
    LocalFree(sid_str);
    if (n <= 0) {
        return;
    }

    PSECURITY_DESCRIPTOR sd = NULL;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, NULL)) {
        SetFileSecurityW(dir_path, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, sd);
        LocalFree(sd);
    }
}

static void ensure_quarantine_root(const wchar_t *q_root) {
    DWORD attrs = GetFileAttributesW(q_root);
    bool existed = (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY));
    if (!existed) {
        if (!create_dirs_recursive(q_root)) {
            return;
        }
        restrict_dir_to_current_user(q_root);
    }

    /* Drop plain README.txt if missing so users always know what the folder is. */
    wchar_t readme_path[4120];
    if (dl_wcs_copy(readme_path, 4120, q_root) &&
        dl_wcs_append(readme_path, 4120, L"\\") &&
        dl_wcs_append(readme_path, 4120, DL_README_FILENAME)) {
        if (GetFileAttributesW(readme_path) == INVALID_FILE_ATTRIBUTES) {
            HANDLE h = CreateFileW(readme_path, GENERIC_WRITE, 0, NULL, CREATE_NEW,
                                   FILE_ATTRIBUTE_NORMAL, NULL);
            if (h != INVALID_HANDLE_VALUE) {
                const char *text = DL_STR_Q_README_TEXT;
                DWORD written = 0;
                WriteFile(h, text, (DWORD)strlen(text), &written, NULL);
                CloseHandle(h);
            }
        }
    }
}

/* --- UTF-8 + TSV escaping helpers --- */

static char *wide_to_utf8_escaped(const wchar_t *ws) {
    if (!ws) {
        ws = L"";
    }
    int bytes = WideCharToMultiByte(CP_UTF8, 0, ws, -1, NULL, 0, NULL, NULL);
    if (bytes <= 0) {
        return NULL;
    }
    char *raw = (char *)malloc((size_t)bytes);
    if (!raw) {
        return NULL;
    }
    WideCharToMultiByte(CP_UTF8, 0, ws, -1, raw, bytes, NULL, NULL);

    /* Worst case every byte expands to 2 bytes (\t, \r, \n, \\). */
    size_t raw_len = strlen(raw);
    char *esc = (char *)malloc(raw_len * 2 + 1);
    if (!esc) {
        free(raw);
        return NULL;
    }
    size_t j = 0;
    for (size_t i = 0; i < raw_len; i++) {
        char ch = raw[i];
        if (ch == '\\') {
            esc[j++] = '\\'; esc[j++] = '\\';
        } else if (ch == '\t') {
            esc[j++] = '\\'; esc[j++] = 't';
        } else if (ch == '\r') {
            esc[j++] = '\\'; esc[j++] = 'r';
        } else if (ch == '\n') {
            esc[j++] = '\\'; esc[j++] = 'n';
        } else {
            esc[j++] = ch;
        }
    }
    esc[j] = '\0';
    free(raw);
    return esc;
}

static wchar_t *utf8_unescaped_to_wide(const char *s) {
    if (!s) {
        return dup_wstr(L"");
    }
    size_t len = strlen(s);
    char *raw = (char *)malloc(len + 1);
    if (!raw) {
        return NULL;
    }
    size_t j = 0;
    for (size_t i = 0; i < len; i++) {
        if (s[i] == '\\' && i + 1 < len) {
            char next = s[++i];
            if (next == 't') raw[j++] = '\t';
            else if (next == 'r') raw[j++] = '\r';
            else if (next == 'n') raw[j++] = '\n';
            else if (next == '\\') raw[j++] = '\\';
            else { raw[j++] = '\\'; raw[j++] = next; }
        } else {
            raw[j++] = s[i];
        }
    }
    raw[j] = '\0';

    int wlen = MultiByteToWideChar(CP_UTF8, 0, raw, -1, NULL, 0);
    if (wlen <= 0) {
        free(raw);
        return dup_wstr(L"");
    }
    wchar_t *out = (wchar_t *)malloc((size_t)wlen * sizeof(wchar_t));
    if (!out) {
        free(raw);
        return NULL;
    }
    MultiByteToWideChar(CP_UTF8, 0, raw, -1, out, wlen);
    free(raw);
    return out;
}

static bool qlist_push(DL_QList *list, const DL_QEntry *entry) {
    if (list->len == list->cap) {
        size_t new_cap = (list->cap == 0) ? 32 : (list->cap * 2);
        DL_QEntry *nb = (DL_QEntry *)realloc(list->items, new_cap * sizeof(DL_QEntry));
        if (!nb) {
            return false;
        }
        list->items = nb;
        list->cap = new_cap;
    }
    list->items[list->len++] = *entry;
    list->total_bytes += entry->size_bytes;
    return true;
}

static void qentry_free(DL_QEntry *e) {
    free(e->root_dir);
    free(e->batch_id);
    free(e->title);
    free(e->original_path);
    free(e->quarantined_path);
    memset(e, 0, sizeof(*e));
}

void dl_q_list_free(DL_QList *list) {
    if (!list) {
        return;
    }
    for (size_t i = 0; i < list->len; i++) {
        qentry_free(&list->items[i]);
    }
    free(list->items);
    memset(list, 0, sizeof(*list));
}

static bool load_single_manifest(const wchar_t *q_root, DL_QList *out_list) {
    wchar_t mpath[4120];
    if (!dl_wcs_copy(mpath, 4120, q_root) ||
        !dl_wcs_append(mpath, 4120, L"\\") ||
        !dl_wcs_append(mpath, 4120, DL_MANIFEST_FILENAME)) {
        return false;
    }

    HANDLE h = CreateFileW(mpath, GENERIC_READ, FILE_SHARE_READ, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        return true; /* No manifest yet is normal (empty Quarantine). */
    }

    LARGE_INTEGER fsz;
    if (!GetFileSizeEx(h, &fsz) || fsz.QuadPart <= 0) {
        CloseHandle(h);
        return true;
    }
    if (fsz.QuadPart > 64LL * 1024LL * 1024LL) {
        CloseHandle(h);
        return false;
    }

    size_t sz = (size_t)fsz.QuadPart;
    char *buf = (char *)malloc(sz + 1);
    if (!buf) {
        CloseHandle(h);
        return false;
    }
    DWORD read = 0;
    BOOL ok = ReadFile(h, buf, (DWORD)sz, &read, NULL);
    CloseHandle(h);
    if (!ok) {
        free(buf);
        return false;
    }
    buf[read] = '\0';

    char *line = buf;
    while (line && *line != '\0') {
        char *eol = line;
        while (*eol != '\0' && *eol != '\r' && *eol != '\n') {
            eol++;
        }
        char saved = *eol;
        *eol = '\0';

        if (line[0] != '\0' && line[0] != '#') {
            char *cols[8];
            int c = 0;
            char *tok = line;
            cols[c++] = tok;
            while (c < 8) {
                char *tab = strchr(tok, '\t');
                if (!tab) break;
                *tab = '\0';
                tok = tab + 1;
                cols[c++] = tok;
            }
            if (c == 8) {
                DL_QEntry e;
                memset(&e, 0, sizeof(e));
                e.root_dir         = dup_wstr(q_root);
                e.batch_id         = utf8_unescaped_to_wide(cols[0]);
                e.mode             = (DL_ScanMode)atoi(cols[1]);
                e.category         = (DL_CategoryId)atoi(cols[2]);
                e.title            = utf8_unescaped_to_wide(cols[3]);
                e.original_path    = utf8_unescaped_to_wide(cols[4]);
                e.quarantined_path = utf8_unescaped_to_wide(cols[5]);
                e.size_bytes       = _strtoui64(cols[6], NULL, 10);
                e.moved_unix_sec   = _strtoui64(cols[7], NULL, 10);
                qlist_push(out_list, &e);
            }
        }

        if (saved == '\0') break;
        line = eol + 1;
        while (*line == '\r' || *line == '\n') {
            line++;
        }
    }

    free(buf);
    return true;
}

/* Atomically write all entries belonging to `q_root` into `<q_root>\manifest.tsv`. */
static bool write_single_manifest_atomic(const wchar_t *q_root, const DL_QList *list) {
    ensure_quarantine_root(q_root);

    wchar_t tmp_path[4120], dst_path[4120];
    if (!dl_wcs_copy(tmp_path, 4120, q_root) ||
        !dl_wcs_append(tmp_path, 4120, L"\\") ||
        !dl_wcs_append(tmp_path, 4120, DL_MANIFEST_TMPNAME) ||
        !dl_wcs_copy(dst_path, 4120, q_root) ||
        !dl_wcs_append(dst_path, 4120, L"\\") ||
        !dl_wcs_append(dst_path, 4120, DL_MANIFEST_FILENAME)) {
        return false;
    }

    HANDLE h = CreateFileW(tmp_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }

    DWORD written = 0;
    bool ok = WriteFile(h, DL_MANIFEST_HEADER, (DWORD)strlen(DL_MANIFEST_HEADER), &written, NULL) != 0;

    for (size_t i = 0; ok && i < list->len; i++) {
        const DL_QEntry *e = &list->items[i];
        if (!wcs_ieq(e->root_dir, q_root)) {
            continue;
        }
        char *c_batch = wide_to_utf8_escaped(e->batch_id);
        char *c_title = wide_to_utf8_escaped(e->title);
        char *c_orig  = wide_to_utf8_escaped(e->original_path);
        char *c_quar  = wide_to_utf8_escaped(e->quarantined_path);

        if (!c_batch || !c_title || !c_orig || !c_quar) {
            ok = false;
        } else {
            size_t line_cap = strlen(c_batch) + strlen(c_title) + strlen(c_orig) + strlen(c_quar) + 128;
            char *line = (char *)malloc(line_cap);
            if (!line) {
                ok = false;
            } else {
                int n = snprintf(line, line_cap, "%s\t%d\t%d\t%s\t%s\t%s\t%llu\t%llu\r\n",
                                 c_batch, (int)e->mode, (int)e->category,
                                 c_title, c_orig, c_quar,
                                 (unsigned long long)e->size_bytes,
                                 (unsigned long long)e->moved_unix_sec);
                if (n <= 0 || !WriteFile(h, line, (DWORD)n, &written, NULL)) {
                    ok = false;
                }
                free(line);
            }
        }
        free(c_batch);
        free(c_title);
        free(c_orig);
        free(c_quar);
    }

    if (ok) {
        ok = FlushFileBuffers(h) != 0;
    }
    CloseHandle(h);

    if (!ok) {
        DeleteFileW(tmp_path);
        return false;
    }
    if (!MoveFileExW(tmp_path, dst_path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(tmp_path);
        return false;
    }
    return true;
}

static void add_skipped(DL_QMoveResult *res,
                        const wchar_t *path,
                        DWORD err,
                        DL_SafetyVerdict sv,
                        const wchar_t *reason,
                        uint64_t size_bytes) {
    res->skipped_count++;
    res->skipped_bytes += size_bytes;
    if (res->skipped_len == res->skipped_cap) {
        size_t new_cap = (res->skipped_cap == 0) ? 16 : (res->skipped_cap * 2);
        DL_QSkippedItem *nb = (DL_QSkippedItem *)realloc(res->skipped, new_cap * sizeof(DL_QSkippedItem));
        if (!nb) {
            return;
        }
        res->skipped = nb;
        res->skipped_cap = new_cap;
    }
    DL_QSkippedItem *si = &res->skipped[res->skipped_len++];
    si->path           = dup_wstr(path);
    si->win32_error    = err;
    si->safety_verdict = sv;
    si->reason         = dup_wstr(reason);
}

void dl_q_move_result_free(DL_QMoveResult *res) {
    if (!res) {
        return;
    }
    for (size_t i = 0; i < res->skipped_len; i++) {
        free(res->skipped[i].path);
        free(res->skipped[i].reason);
    }
    free(res->skipped);
    memset(res, 0, sizeof(*res));
}

static LONG g_batch_seq = 0;

static bool ext_path_buf(const wchar_t *path, wchar_t *out, size_t out_cap) {
    if (!path || !out || out_cap < 8) return false;
    if (dl_path_to_extended_w(path, out, out_cap)) return true;
    return dl_wcs_copy(out, out_cap, path);
}

static DWORD ext_get_attrs_w(const wchar_t *path) {
    wchar_t ext[4300];
    if (ext_path_buf(path, ext, 4300)) {
        return GetFileAttributesW(ext);
    }
    return GetFileAttributesW(path);
}

static BOOL ext_move_file_w(const wchar_t *src, const wchar_t *dst, DWORD flags) {
    wchar_t esrc[4300], edst[4300];
    if (ext_path_buf(src, esrc, 4300) && ext_path_buf(dst, edst, 4300)) {
        return MoveFileExW(esrc, edst, flags);
    }
    return MoveFileExW(src, dst, flags);
}

static BOOL ext_delete_file_w(const wchar_t *path) {
    wchar_t ext[4300];
    if (ext_path_buf(path, ext, 4300)) {
        SetFileAttributesW(ext, FILE_ATTRIBUTE_NORMAL);
        return DeleteFileW(ext);
    }
    SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL);
    return DeleteFileW(path);
}

static void make_batch_id(wchar_t *out, size_t cap) {
    SYSTEMTIME st;
    GetLocalTime(&st);
    LONG seq = InterlockedIncrement(&g_batch_seq);
    swprintf(out, cap, L"%04u%02u%02u_%02u%02u%02u_%03u_%02ld",
             st.wYear, st.wMonth, st.wDay,
             st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
             (long)(seq % 100));
}

static const wchar_t *safe_basename(const wchar_t *path) {
    const wchar_t *sep = wcsrchr(path, L'\\');
    return sep ? (sep + 1) : path;
}

static void try_remove_empty_dir(const wchar_t *dir_path) {
    RemoveDirectoryW(dir_path); /* succeeds only if directory is completely empty */
}

static void cleanup_empty_parent_batch_dir(const wchar_t *q_file_path, const wchar_t *q_root) {
    wchar_t parent[4096];
    if (!dl_wcs_copy(parent, 4096, q_file_path)) {
        return;
    }
    wchar_t *sep = wcsrchr(parent, L'\\');
    if (!sep) {
        return;
    }
    *sep = L'\0';
    if (dl_path_is_strictly_under(parent, q_root)) {
        try_remove_empty_dir(parent);
    }
}

bool dl_quarantine_move_items(const DL_QItemToMove *items,
                              size_t count,
                              DL_ScanMode mode,
                              const wchar_t *app_data_dir,
                              const wchar_t *override_q_root,
                              const DL_SafetyContext *sctx,
                              const volatile LONG *cancel_flag,
                              DL_QMoveResult *out_result) {
    if (!out_result) {
        return false;
    }
    memset(out_result, 0, sizeof(*out_result));
    make_batch_id(out_result->batch_id, sizeof(out_result->batch_id) / sizeof(out_result->batch_id[0]));

    if (!items || count == 0) {
        return true;
    }

    uint64_t now_unix = dl_unix_now_sec();

    /* Track touched Quarantine roots & their loaded manifests so we commit atomically once per root. */
    wchar_t *touched_roots[DL_MAX_DRIVES];
    size_t touched_count = 0;
    DL_QList combined;
    memset(&combined, 0, sizeof(combined));
    memset(touched_roots, 0, sizeof(touched_roots));

    bool space_checked[26] = {false};
    bool space_ok[26] = {false};

    for (size_t i = 0; i < count; i++) {
        if (cancel_flag && InterlockedCompareExchange((volatile LONG *)cancel_flag, 0, 0) != 0) {
            break;
        }
        const DL_QItemToMove *it = &items[i];
        if (!it->path || it->path[0] == L'\0') {
            add_skipped(out_result, L"", ERROR_INVALID_NAME, DL_SAFE_DENY_EMPTY,
                        DL_STR_SAFE_EMPTY, it->size_bytes);
            continue;
        }

        /* 1. HARD DENY-LIST enforced INSIDE the move engine itself! */
        DL_SafetyVerdict sv = dl_safety_check_move_path_w(it->path, sctx);
        if (sv != DL_SAFE_OK) {
            add_skipped(out_result, it->path, ERROR_ACCESS_DENIED, sv,
                        dl_safety_verdict_text(sv), it->size_bytes);
            continue;
        }

        wchar_t canon_src[4096];
        if (!dl_path_canonicalize_w(it->path, canon_src, 4096)) {
            add_skipped(out_result, it->path, ERROR_INVALID_NAME, DL_SAFE_DENY_CANON_FAILED,
                        DL_STR_SAFE_CANON_FAILED, it->size_bytes);
            continue;
        }

        /* 2. Check attributes right before move (avoid symlink swap / missing file). */
        DWORD attrs = ext_get_attrs_w(canon_src);
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            add_skipped(out_result, canon_src, GetLastError(), DL_SAFE_OK,
                        DL_STR_Q_SKIP_MISSING, it->size_bytes);
            continue;
        }
        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) {
            add_skipped(out_result, canon_src, ERROR_ACCESS_DENIED, DL_SAFE_OK,
                        DL_STR_Q_SKIP_REPARSE, it->size_bytes);
            continue;
        }

        wchar_t dl = drive_letter_upper(canon_src);
        if (dl < L'A' || dl > L'Z') {
            add_skipped(out_result, canon_src, ERROR_INVALID_DRIVE, DL_SAFE_DENY_CANON_FAILED,
                        DL_STR_SAFE_CANON_FAILED, it->size_bytes);
            continue;
        }

        /* 3. Pre-flight free-space check (100 MB safety buffer on that drive). */
        int didx = (int)(dl - L'A');
        if (!space_checked[didx]) {
            wchar_t droot[4] = { dl, L':', L'\\', L'\0' };
            space_ok[didx] = dl_quarantine_check_free_space(droot, 0, NULL);
            space_checked[didx] = true;
        }
        if (!space_ok[didx]) {
            out_result->low_space_aborted = true;
            add_skipped(out_result, canon_src, ERROR_DISK_FULL, DL_SAFE_OK,
                        DL_STR_Q_SKIP_LOW_SPACE, it->size_bytes);
            continue;
        }

        /* 4. Resolve per-drive Quarantine root (same-drive rename!). */
        wchar_t q_root[4096];
        if (override_q_root && override_q_root[0] != L'\0') {
            if (!dl_path_canonicalize_w(override_q_root, q_root, 4096)) {
                add_skipped(out_result, canon_src, ERROR_INVALID_NAME, DL_SAFE_DENY_CANON_FAILED,
                            DL_STR_SAFE_CANON_FAILED, it->size_bytes);
                continue;
            }
        } else {
            if (!dl_quarantine_root_for_drive(dl, app_data_dir, q_root, 4096)) {
                add_skipped(out_result, canon_src, ERROR_INVALID_DRIVE, DL_SAFE_OK,
                            DL_STR_Q_SKIP_MOVE_FAILED, it->size_bytes);
                continue;
            }
        }

        /* Load existing manifest for this root once. */
        bool already_loaded = false;
        for (size_t t = 0; t < touched_count; t++) {
            if (wcs_ieq(touched_roots[t], q_root)) {
                already_loaded = true;
                break;
            }
        }
        if (!already_loaded && touched_count < DL_MAX_DRIVES) {
            ensure_quarantine_root(q_root);
            load_single_manifest(q_root, &combined);
            touched_roots[touched_count++] = dup_wstr(q_root);
        }

        wchar_t batch_dir[4120];
        if (!dl_wcs_copy(batch_dir, 4120, q_root) ||
            !dl_wcs_append(batch_dir, 4120, L"\\") ||
            !dl_wcs_append(batch_dir, 4120, out_result->batch_id) ||
            !create_dirs_recursive(batch_dir)) {
            add_skipped(out_result, canon_src, GetLastError(), DL_SAFE_OK,
                        DL_STR_Q_SKIP_MOVE_FAILED, it->size_bytes);
            continue;
        }

        wchar_t dst_name[512];
        swprintf(dst_name, 512, L"%zu_%ls", i + 1, safe_basename(canon_src));
        wchar_t dst_path[4200];
        if (!dl_wcs_copy(dst_path, 4200, batch_dir) ||
            !dl_wcs_append(dst_path, 4200, L"\\") ||
            !dl_wcs_append(dst_path, 4200, dst_name)) {
            add_skipped(out_result, canon_src, ERROR_FILENAME_EXCED_RANGE, DL_SAFE_OK,
                        DL_STR_Q_SKIP_MOVE_FAILED, it->size_bytes);
            continue;
        }

        /* Same-drive instant rename (extended \\?\ paths work even when LongPathsEnabled=0). */
        if (!ext_move_file_w(canon_src, dst_path, 0)) {
            DWORD err = GetLastError();
            const wchar_t *reason = DL_STR_Q_SKIP_MOVE_FAILED;
            if (err == ERROR_SHARING_VIOLATION || err == ERROR_LOCK_VIOLATION) {
                reason = DL_STR_Q_SKIP_IN_USE;
            } else if (err == ERROR_ACCESS_DENIED) {
                reason = DL_STR_Q_SKIP_ACCESS_DENIED;
            }
            add_skipped(out_result, canon_src, err, DL_SAFE_OK, reason, it->size_bytes);
            continue;
        }

        DL_QEntry e;
        memset(&e, 0, sizeof(e));
        e.root_dir         = dup_wstr(q_root);
        e.batch_id         = dup_wstr(out_result->batch_id);
        e.mode             = mode;
        e.category         = it->category;
        e.title            = dup_wstr(it->title ? it->title : L"");
        e.original_path    = dup_wstr(canon_src);
        e.quarantined_path = dup_wstr(dst_path);
        e.size_bytes       = it->size_bytes;
        e.moved_unix_sec   = now_unix;
        qlist_push(&combined, &e);

        out_result->moved_count++;
        out_result->moved_bytes += it->size_bytes;
    }

    /* Atomically commit every touched root's manifest. */
    bool commit_ok = true;
    for (size_t t = 0; t < touched_count; t++) {
        if (!write_single_manifest_atomic(touched_roots[t], &combined)) {
            commit_ok = false;
        }
        free(touched_roots[t]);
    }
    dl_q_list_free(&combined);
    return commit_ok;
}

bool dl_quarantine_load_roots(const wchar_t *const *roots,
                              size_t root_count,
                              DL_QList *out_list) {
    if (!out_list) {
        return false;
    }
    memset(out_list, 0, sizeof(*out_list));
    if (!roots || root_count == 0) {
        return true;
    }
    bool all_ok = true;
    for (size_t i = 0; i < root_count; i++) {
        if (roots[i] && roots[i][0] != L'\0') {
            if (!load_single_manifest(roots[i], out_list)) {
                all_ok = false;
            }
        }
    }
    return all_ok;
}

static int cmp_by_category(const void *a, const void *b) {
    const DL_QEntry *ea = (const DL_QEntry *)a;
    const DL_QEntry *eb = (const DL_QEntry *)b;
    if ((int)ea->category != (int)eb->category) return (int)ea->category - (int)eb->category;
    if (eb->size_bytes > ea->size_bytes) return 1;
    if (eb->size_bytes < ea->size_bytes) return -1;
    return 0;
}

static int cmp_by_session(const void *a, const void *b) {
    const DL_QEntry *ea = (const DL_QEntry *)a;
    const DL_QEntry *eb = (const DL_QEntry *)b;
    if (eb->moved_unix_sec > ea->moved_unix_sec) return 1;
    if (eb->moved_unix_sec < ea->moved_unix_sec) return -1;
    return CompareStringOrdinal(eb->batch_id ? eb->batch_id : L"", -1,
                                ea->batch_id ? ea->batch_id : L"", -1, TRUE) - CSTR_EQUAL;
}

static int cmp_by_oldest(const void *a, const void *b) {
    const DL_QEntry *ea = (const DL_QEntry *)a;
    const DL_QEntry *eb = (const DL_QEntry *)b;
    if (ea->moved_unix_sec < eb->moved_unix_sec) return -1;
    if (ea->moved_unix_sec > eb->moved_unix_sec) return 1;
    return 0;
}

void dl_quarantine_sort_list(DL_QList *list, DL_QuarantineGroupBy group_by) {
    if (!list || list->len < 2) {
        return;
    }
    if (group_by == DL_QGROUP_CATEGORY) {
        qsort(list->items, list->len, sizeof(DL_QEntry), cmp_by_category);
    } else if (group_by == DL_QGROUP_SESSION) {
        qsort(list->items, list->len, sizeof(DL_QEntry), cmp_by_session);
    } else {
        qsort(list->items, list->len, sizeof(DL_QEntry), cmp_by_oldest);
    }
}

/* Generate a non-colliding restore path: "dir\stem (restored).ext", "(restored 2)", ... */
static bool make_non_colliding_restore_path(const wchar_t *orig_path,
                                            wchar_t *out, size_t out_cap,
                                            bool *out_was_renamed) {
    *out_was_renamed = false;
    if (ext_get_attrs_w(orig_path) == INVALID_FILE_ATTRIBUTES) {
        return dl_wcs_copy(out, out_cap, orig_path);
    }

    const wchar_t *sep = wcsrchr(orig_path, L'\\');
    size_t dir_len = sep ? (size_t)(sep - orig_path + 1) : 0;
    const wchar_t *base = sep ? (sep + 1) : orig_path;
    const wchar_t *dot = wcsrchr(base, L'.');

    wchar_t dir[4096], stem[512], ext[128];
    dir[0] = stem[0] = ext[0] = L'\0';
    if (dir_len > 0 && dir_len < 4096) {
        wmemcpy(dir, orig_path, dir_len);
        dir[dir_len] = L'\0';
    }
    if (dot && dot != base) {
        size_t slen = (size_t)(dot - base);
        if (slen >= 512) slen = 511;
        wmemcpy(stem, base, slen);
        stem[slen] = L'\0';
        dl_wcs_copy(ext, 128, dot);
    } else {
        dl_wcs_copy(stem, 512, base);
    }

    for (unsigned int attempt = 1; attempt <= 9999; attempt++) {
        int n = 0;
        if (attempt == 1) {
            n = swprintf(out, out_cap, L"%ls%ls (restored)%ls", dir, stem, ext);
        } else {
            n = swprintf(out, out_cap, L"%ls%ls (restored %u)%ls", dir, stem, attempt, ext);
        }
        if (n <= 0 || (size_t)n >= out_cap) {
            return false;
        }
        if (ext_get_attrs_w(out) == INVALID_FILE_ATTRIBUTES) {
            *out_was_renamed = true;
            return true;
        }
    }
    return false;
}

static bool index_in_array(size_t idx, const size_t *arr, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (arr[i] == idx) return true;
    }
    return false;
}

static bool commit_remaining_manifest(const DL_QList *list, const bool *removed) {
    DL_QList remaining;
    memset(&remaining, 0, sizeof(remaining));
    wchar_t *roots[DL_MAX_DRIVES];
    size_t root_count = 0;
    memset(roots, 0, sizeof(roots));

    for (size_t i = 0; i < list->len; i++) {
        bool seen = false;
        for (size_t r = 0; r < root_count; r++) {
            if (wcs_ieq(roots[r], list->items[i].root_dir)) {
                seen = true;
                break;
            }
        }
        if (!seen && root_count < DL_MAX_DRIVES) {
            roots[root_count++] = dup_wstr(list->items[i].root_dir);
        }
        if (!removed[i]) {
            DL_QEntry copy;
            copy.root_dir         = dup_wstr(list->items[i].root_dir);
            copy.batch_id         = dup_wstr(list->items[i].batch_id);
            copy.mode             = list->items[i].mode;
            copy.category         = list->items[i].category;
            copy.title            = dup_wstr(list->items[i].title);
            copy.original_path    = dup_wstr(list->items[i].original_path);
            copy.quarantined_path = dup_wstr(list->items[i].quarantined_path);
            copy.size_bytes       = list->items[i].size_bytes;
            copy.moved_unix_sec   = list->items[i].moved_unix_sec;
            qlist_push(&remaining, &copy);
        }
    }

    bool ok = true;
    for (size_t r = 0; r < root_count; r++) {
        if (!write_single_manifest_atomic(roots[r], &remaining)) {
            ok = false;
        }
        free(roots[r]);
    }
    dl_q_list_free(&remaining);
    return ok;
}

bool dl_quarantine_restore_indices(const DL_QList *list,
                                   const size_t *indices,
                                   size_t index_count,
                                   DL_QRestoreResult *out_result) {
    if (!out_result) {
        return false;
    }
    memset(out_result, 0, sizeof(*out_result));
    if (!list || list->len == 0 || !indices || index_count == 0) {
        return true;
    }

    bool *removed = (bool *)calloc(list->len, sizeof(bool));
    if (!removed) {
        return false;
    }

    for (size_t i = 0; i < list->len; i++) {
        if (!index_in_array(i, indices, index_count)) {
            continue;
        }
        const DL_QEntry *e = &list->items[i];
        /* Safety: only restore entries that actually live inside their Quarantine root. */
        if (!dl_path_is_strictly_under(e->quarantined_path, e->root_dir)) {
            out_result->failed_count++;
            continue;
        }
        if (!create_parent_dirs(e->original_path)) {
            out_result->failed_count++;
            continue;
        }
        wchar_t target[4200];
        bool renamed = false;
        if (!make_non_colliding_restore_path(e->original_path, target, 4200, &renamed)) {
            out_result->failed_count++;
            continue;
        }
        if (!ext_move_file_w(e->quarantined_path, target, 0)) {
            out_result->failed_count++;
            continue;
        }
        removed[i] = true;
        out_result->restored_count++;
        out_result->restored_bytes += e->size_bytes;
        if (renamed) {
            out_result->renamed_count++;
        }
        cleanup_empty_parent_batch_dir(e->quarantined_path, e->root_dir);
    }

    bool ok = commit_remaining_manifest(list, removed);
    free(removed);
    return ok;
}

bool dl_quarantine_restore_last_batch(const DL_QList *list,
                                      DL_QRestoreResult *out_result) {
    if (!list || list->len == 0) {
        if (out_result) memset(out_result, 0, sizeof(*out_result));
        return true;
    }
    /* Find newest entry by moved_unix_sec. */
    size_t newest = 0;
    for (size_t i = 1; i < list->len; i++) {
        if (list->items[i].moved_unix_sec >= list->items[newest].moved_unix_sec) {
            newest = i;
        }
    }
    const wchar_t *target_batch = list->items[newest].batch_id;
    size_t *indices = (size_t *)malloc(list->len * sizeof(size_t));
    if (!indices) {
        return false;
    }
    size_t n = 0;
    for (size_t i = 0; i < list->len; i++) {
        if (wcs_ieq(list->items[i].batch_id, target_batch)) {
            indices[n++] = i;
        }
    }
    bool ok = dl_quarantine_restore_indices(list, indices, n, out_result);
    free(indices);
    return ok;
}

bool dl_quarantine_delete_indices(const DL_QList *list,
                                  const size_t *indices,
                                  size_t index_count,
                                  DL_QDeleteResult *out_result) {
    if (!out_result) {
        return false;
    }
    memset(out_result, 0, sizeof(*out_result));
    if (!list || list->len == 0 || !indices || index_count == 0) {
        return true;
    }

    bool *removed = (bool *)calloc(list->len, sizeof(bool));
    if (!removed) {
        return false;
    }

    for (size_t i = 0; i < list->len; i++) {
        if (!index_in_array(i, indices, index_count)) {
            continue;
        }
        const DL_QEntry *e = &list->items[i];
        /* STRICT GUARD: refuse permanent delete for any path outside its Quarantine root. */
        wchar_t canon_q[4096], canon_r[4096];
        if (!dl_path_canonicalize_w(e->quarantined_path, canon_q, 4096) ||
            !dl_path_canonicalize_w(e->root_dir, canon_r, 4096) ||
            !dl_path_is_strictly_under(canon_q, canon_r)) {
            out_result->failed_count++;
            continue;
        }
        DWORD attrs = ext_get_attrs_w(canon_q);
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            /* Already deleted manually outside DiskLight — remove stale manifest row. */
            removed[i] = true;
            continue;
        }
        if (ext_delete_file_w(canon_q)) {
            removed[i] = true;
            out_result->deleted_count++;
            out_result->deleted_bytes += e->size_bytes;
            cleanup_empty_parent_batch_dir(canon_q, canon_r);
        } else {
            out_result->failed_count++;
        }
    }

    bool ok = commit_remaining_manifest(list, removed);
    free(removed);
    return ok;
}

bool dl_quarantine_empty_all(const DL_QList *list,
                             DL_QDeleteResult *out_result) {
    if (!list || list->len == 0) {
        if (out_result) memset(out_result, 0, sizeof(*out_result));
        return true;
    }
    size_t *indices = (size_t *)malloc(list->len * sizeof(size_t));
    if (!indices) {
        return false;
    }
    for (size_t i = 0; i < list->len; i++) {
        indices[i] = i;
    }
    bool ok = dl_quarantine_delete_indices(list, indices, list->len, out_result);
    free(indices);
    return ok;
}

bool dl_quarantine_prune_older_than(const wchar_t *const *roots,
                                    size_t root_count,
                                    uint32_t max_age_days,
                                    uint64_t now_unix_sec,
                                    DL_QDeleteResult *out_result) {
    if (out_result) {
        memset(out_result, 0, sizeof(*out_result));
    }
    /* Default retention policy is 0 ("Never") — do nothing. */
    if (max_age_days == 0 || !roots || root_count == 0) {
        return true;
    }

    DL_QList list;
    if (!dl_quarantine_load_roots(roots, root_count, &list)) {
        dl_q_list_free(&list);
        return false;
    }
    if (list.len == 0) {
        dl_q_list_free(&list);
        return true;
    }

    uint64_t max_age_sec = (uint64_t)max_age_days * 86400ULL;
    size_t *expired = (size_t *)malloc(list.len * sizeof(size_t));
    if (!expired) {
        dl_q_list_free(&list);
        return false;
    }
    size_t exp_count = 0;
    for (size_t i = 0; i < list.len; i++) {
        uint64_t moved = list.items[i].moved_unix_sec;
        if (now_unix_sec > moved && (now_unix_sec - moved) >= max_age_sec) {
            expired[exp_count++] = i;
        }
    }

    DL_QDeleteResult dummy;
    bool ok = dl_quarantine_delete_indices(&list, expired, exp_count,
                                           out_result ? out_result : &dummy);
    free(expired);
    dl_q_list_free(&list);
    return ok;
}

bool dl_send_to_recycle_bin(const wchar_t *const *paths,
                            size_t count,
                            const DL_SafetyContext *sctx,
                            uint64_t *out_deleted_count,
                            uint64_t *out_failed_count) {
    if (out_deleted_count) *out_deleted_count = 0;
    if (out_failed_count)  *out_failed_count  = 0;
    if (!paths || count == 0) {
        return true;
    }

    uint64_t ok_n = 0, fail_n = 0;
    for (size_t i = 0; i < count; i++) {
        if (!paths[i] || dl_safety_check_move_path_w(paths[i], sctx) != DL_SAFE_OK) {
            fail_n++;
            continue;
        }
        wchar_t canon[4096];
        if (!dl_path_canonicalize_w(paths[i], canon, 4096)) {
            fail_n++;
            continue;
        }
        size_t len = wcslen(canon);
        if (len + 2 > 4096) {
            fail_n++;
            continue;
        }
        /* SHFileOperationW requires a double-NUL-terminated string. */
        canon[len + 1] = L'\0';

        SHFILEOPSTRUCTW op;
        memset(&op, 0, sizeof(op));
        op.wFunc  = FO_DELETE;
        op.pFrom  = canon;
        op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT;

        if (SHFileOperationW(&op) == 0 && !op.fAnyOperationsAborted) {
            ok_n++;
        } else {
            fail_n++;
        }
    }

    if (out_deleted_count) *out_deleted_count = ok_n;
    if (out_failed_count)  *out_failed_count  = fail_n;
    return fail_n == 0;
}
