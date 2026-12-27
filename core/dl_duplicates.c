#include "dl_duplicates.h"
#include "dl_sha256.h"
#include "dl_format.h"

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

#define DL_DUP_MAX_DEPTH 48
#define DL_CMP_CHUNK     (64u * 1024u)

typedef struct CandFile {
    wchar_t  *path;
    uint64_t  size;
    FILETIME  last_write;
    DWORD     vol_serial;
    uint64_t  file_index;
    uint8_t   partial_hash[DL_SHA256_DIGEST_SIZE];
    uint8_t   full_hash[DL_SHA256_DIGEST_SIZE];
    bool      has_partial;
    bool      has_full;
} CandFile;

typedef struct CandList {
    CandFile *items;
    size_t    len;
    size_t    cap;
    uint64_t  hard_links_skipped;
    bool      cancelled;
} CandList;

static wchar_t *dup_w(const wchar_t *s) {
    if (!s) return NULL;
    size_t n = wcslen(s);
    wchar_t *p = (wchar_t *)malloc((n + 1) * sizeof(wchar_t));
    if (!p) return NULL;
    wmemcpy(p, s, n + 1);
    return p;
}

static bool is_cancelled(const volatile LONG *flag, CandList *cl) {
    if (cl && cl->cancelled) return true;
    if (flag && InterlockedCompareExchange((volatile LONG *)flag, 0, 0) != 0) {
        if (cl) cl->cancelled = true;
        return true;
    }
    return false;
}

static bool is_skip_dir_name(const wchar_t *name) {
    static const wchar_t *const kSkip[] = {
        L".git", L"node_modules", L"__pycache__", L".venv", L"venv",
        L"AppData", L"OneDrive", L"Dropbox", L"iCloudDrive",
        L".DiskLight-Quarantine"
    };
    const size_t n = sizeof(kSkip) / sizeof(kSkip[0]);
    for (size_t i = 0; i < n; i++) {
        if (CompareStringOrdinal(name, -1, kSkip[i], -1, TRUE) == CSTR_EQUAL) {
            return true;
        }
    }
    return false;
}

static bool is_excluded(const wchar_t *path, const wchar_t *const *excl, size_t count) {
    for (size_t i = 0; i < count; i++) {
        if (excl[i] && dl_path_is_same_or_under(path, excl[i])) return true;
    }
    return false;
}

static void cand_push(CandList *cl, const CandFile *c) {
    if (cl->len == cl->cap) {
        size_t nc = (cl->cap == 0) ? 128 : (cl->cap * 2);
        CandFile *nb = (CandFile *)realloc(cl->items, nc * sizeof(CandFile));
        if (!nb) return;
        cl->items = nb;
        cl->cap = nc;
    }
    cl->items[cl->len++] = *c;
}

static void cand_free(CandList *cl) {
    for (size_t i = 0; i < cl->len; i++) {
        free(cl->items[i].path);
    }
    free(cl->items);
    memset(cl, 0, sizeof(*cl));
}

static bool check_hardlink_and_id(const wchar_t *canon_path,
                                  DWORD *out_vol, uint64_t *out_idx,
                                  bool *out_is_hardlink) {
    *out_vol = 0;
    *out_idx = 0;
    *out_is_hardlink = false;

    wchar_t ext[4300];
    const wchar_t *t = dl_path_to_extended_w(canon_path, ext, 4300) ? ext : canon_path;
    HANDLE h = CreateFileW(t, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    BY_HANDLE_FILE_INFORMATION bhfi;
    BOOL ok = GetFileInformationByHandle(h, &bhfi);
    CloseHandle(h);
    if (!ok) {
        return false;
    }
    if (bhfi.nNumberOfLinks > 1) {
        *out_is_hardlink = true;
        return true;
    }
    *out_vol = bhfi.dwVolumeSerialNumber;
    *out_idx = ((uint64_t)bhfi.nFileIndexHigh << 32) | (uint64_t)bhfi.nFileIndexLow;
    return true;
}

static void collect_candidates(CandList *cl,
                               const wchar_t *canon_dir,
                               uint64_t min_bytes,
                               const wchar_t *const *excl,
                               size_t excl_count,
                               const DL_SafetyContext *sctx,
                               const volatile LONG *cancel_flag,
                               int depth) {
    if (depth > DL_DUP_MAX_DEPTH || is_cancelled(cancel_flag, cl)) return;
    if (is_excluded(canon_dir, excl, excl_count)) return;

    size_t dlen = wcslen(canon_dir);
    size_t pat_cap = dlen + 16;
    wchar_t *pat = (wchar_t *)malloc(pat_cap * sizeof(wchar_t));
    if (!pat) return;
    if (!dl_path_to_extended_w(canon_dir, pat, pat_cap)) {
        free(pat);
        return;
    }
    if (pat[wcslen(pat) - 1] != L'\\') dl_wcs_append(pat, pat_cap, L"\\");
    dl_wcs_append(pat, pat_cap, L"*");

    WIN32_FIND_DATAW ffd;
    HANDLE hFind = FindFirstFileExW(pat, FindExInfoBasic, &ffd,
                                    FindExSearchNameMatch, NULL,
                                    FIND_FIRST_EX_LARGE_FETCH);
    free(pat);
    if (hFind == INVALID_HANDLE_VALUE) return;

    do {
        if (is_cancelled(cancel_flag, cl)) break;
        if ((ffd.cFileName[0] == L'.' && ffd.cFileName[1] == L'\0') ||
            (ffd.cFileName[0] == L'.' && ffd.cFileName[1] == L'.' && ffd.cFileName[2] == L'\0')) {
            continue;
        }
        DWORD attrs = ffd.dwFileAttributes;
        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) continue;

        size_t ccap = dlen + wcslen(ffd.cFileName) + 8;
        wchar_t *child = (wchar_t *)malloc(ccap * sizeof(wchar_t));
        if (!child) continue;
        dl_wcs_copy(child, ccap, canon_dir);
        if (child[wcslen(child) - 1] != L'\\') dl_wcs_append(child, ccap, L"\\");
        dl_wcs_append(child, ccap, ffd.cFileName);

        if (attrs & FILE_ATTRIBUTE_DIRECTORY) {
            if (!is_skip_dir_name(ffd.cFileName) &&
                !is_excluded(child, excl, excl_count) &&
                dl_safety_check_move_path_w(child, sctx) == DL_SAFE_OK) {
                collect_candidates(cl, child, min_bytes, excl, excl_count,
                                   sctx, cancel_flag, depth + 1);
            }
            free(child);
            continue;
        }

        if (attrs & (FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)) {
            free(child);
            continue;
        }
        uint64_t sz = ((uint64_t)ffd.nFileSizeHigh << 32) | (uint64_t)ffd.nFileSizeLow;
        if (sz == 0 || sz < min_bytes || is_excluded(child, excl, excl_count)) {
            free(child);
            continue;
        }
        if (dl_safety_check_move_path_w(child, sctx) != DL_SAFE_OK) {
            free(child);
            continue;
        }

        DWORD vol = 0;
        uint64_t fidx = 0;
        bool is_hl = false;
        if (!check_hardlink_and_id(child, &vol, &fidx, &is_hl)) {
            free(child);
            continue;
        }
        if (is_hl) {
            cl->hard_links_skipped++;
            free(child);
            continue;
        }

        CandFile cf;
        memset(&cf, 0, sizeof(cf));
        cf.path       = child;
        cf.size       = sz;
        cf.last_write = ffd.ftLastWriteTime;
        cf.vol_serial = vol;
        cf.file_index = fidx;
        cand_push(cl, &cf);
    } while (FindNextFileW(hFind, &ffd));

    FindClose(hFind);
}

static int cmp_cand_size(const void *a, const void *b) {
    const CandFile *ca = (const CandFile *)a;
    const CandFile *cb = (const CandFile *)b;
    if (cb->size > ca->size) return 1;
    if (cb->size < ca->size) return -1;
    return CompareStringOrdinal(ca->path, -1, cb->path, -1, TRUE) - CSTR_EQUAL;
}

static bool files_byte_equal(const wchar_t *path_a, const wchar_t *path_b,
                             const volatile LONG *cancel_flag) {
    wchar_t ea[4300], eb[4300];
    const wchar_t *ta = dl_path_to_extended_w(path_a, ea, 4300) ? ea : path_a;
    const wchar_t *tb = dl_path_to_extended_w(path_b, eb, 4300) ? eb : path_b;

    HANDLE ha = CreateFileW(ta, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (ha == INVALID_HANDLE_VALUE) return false;
    HANDLE hb = CreateFileW(tb, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (hb == INVALID_HANDLE_VALUE) {
        CloseHandle(ha);
        return false;
    }

    uint8_t *ba = (uint8_t *)malloc(DL_CMP_CHUNK);
    uint8_t *bb = (uint8_t *)malloc(DL_CMP_CHUNK);
    bool equal = false;
    if (ba && bb) {
        equal = true;
        for (;;) {
            if (cancel_flag && InterlockedCompareExchange((volatile LONG *)cancel_flag, 0, 0) != 0) {
                equal = false;
                break;
            }
            DWORD ra = 0, rb = 0;
            if (!ReadFile(ha, ba, DL_CMP_CHUNK, &ra, NULL) ||
                !ReadFile(hb, bb, DL_CMP_CHUNK, &rb, NULL)) {
                equal = false;
                break;
            }
            if (ra != rb) {
                equal = false;
                break;
            }
            if (ra == 0) break;
            if (memcmp(ba, bb, ra) != 0) {
                equal = false;
                break;
            }
        }
    }
    free(ba);
    free(bb);
    CloseHandle(ha);
    CloseHandle(hb);
    return equal;
}

static bool dup_push_group(DL_DupResult *res, size_t *cap, const DL_DupGroup *g) {
    if (res->groups_len == *cap) {
        size_t nc = (*cap == 0) ? 16 : (*cap * 2);
        DL_DupGroup *nb = (DL_DupGroup *)realloc(res->groups, nc * sizeof(DL_DupGroup));
        if (!nb) return false;
        res->groups = nb;
        *cap = nc;
    }
    res->groups[res->groups_len++] = *g;
    res->total_reclaimable_bytes += g->reclaimable_bytes;
    return true;
}

static int cmp_dup_group_desc(const void *a, const void *b) {
    const DL_DupGroup *ga = (const DL_DupGroup *)a;
    const DL_DupGroup *gb = (const DL_DupGroup *)b;
    if (gb->reclaimable_bytes > ga->reclaimable_bytes) return 1;
    if (gb->reclaimable_bytes < ga->reclaimable_bytes) return -1;
    return 0;
}

bool dl_duplicates_find(const wchar_t *const *roots,
                        size_t root_count,
                        uint64_t min_bytes,
                        const wchar_t *const *exclude_dirs,
                        size_t exclude_count,
                        const DL_SafetyContext *sctx,
                        const volatile LONG *cancel_flag,
                        DL_DupResult *out_result) {
    if (!out_result) return false;
    memset(out_result, 0, sizeof(*out_result));
    if (!roots || root_count == 0) return true;
    if (min_bytes == 0) min_bytes = 1;

    CandList cl;
    memset(&cl, 0, sizeof(cl));

    for (size_t i = 0; i < root_count; i++) {
        if (!roots[i] || roots[i][0] == L'\0') continue;
        wchar_t canon[4096];
        if (!dl_path_canonicalize_w(roots[i], canon, 4096)) continue;
        if (dl_safety_check_move_path_w(canon, sctx) != DL_SAFE_OK) continue;
        collect_candidates(&cl, canon, min_bytes, exclude_dirs, exclude_count,
                           sctx, cancel_flag, 0);
        if (cl.cancelled) break;
    }

    out_result->hard_links_skipped = cl.hard_links_skipped;
    out_result->files_considered   = (uint64_t)cl.len;
    if (cl.cancelled || cl.len < 2) {
        out_result->was_cancelled = cl.cancelled;
        cand_free(&cl);
        return !out_result->was_cancelled;
    }

    /* Stage 1: Group by exact file size. */
    qsort(cl.items, cl.len, sizeof(CandFile), cmp_cand_size);
    size_t gcap = 0;

    size_t start = 0;
    while (start < cl.len && !is_cancelled(cancel_flag, &cl)) {
        size_t end = start + 1;
        while (end < cl.len && cl.items[end].size == cl.items[start].size) {
            end++;
        }
        size_t span = end - start;
        if (span >= 2) {
            /* Stage 2: Partial SHA-256 (first 64 KB + last 64 KB). */
            for (size_t i = start; i < end && !is_cancelled(cancel_flag, &cl); i++) {
                cl.items[i].has_partial = dl_sha256_file_partial_w(
                    cl.items[i].path, cl.items[i].size, cl.items[i].partial_hash);
            }

            /* Pairwise match within same-size bucket:
             * Skip any two entries sharing the same (vol_serial, file_index). */
            bool *used = (bool *)calloc(span, sizeof(bool));
            if (used) {
                for (size_t a = 0; a < span && !is_cancelled(cancel_flag, &cl); a++) {
                    if (used[a] || !cl.items[start + a].has_partial) continue;

                    size_t *matches = (size_t *)malloc(span * sizeof(size_t));
                    if (!matches) break;
                    size_t mcount = 0;
                    matches[mcount++] = start + a;

                    for (size_t b = a + 1; b < span && !is_cancelled(cancel_flag, &cl); b++) {
                        if (used[b] || !cl.items[start + b].has_partial) continue;
                        CandFile *fa = &cl.items[start + a];
                        CandFile *fb = &cl.items[start + b];
                        /* Same underlying NTFS file ID -> skip (already deduplicated). */
                        if (fa->vol_serial == fb->vol_serial && fa->file_index == fb->file_index &&
                            fa->file_index != 0) {
                            used[b] = true;
                            continue;
                        }
                        if (memcmp(fa->partial_hash, fb->partial_hash, DL_SHA256_DIGEST_SIZE) != 0) {
                            continue;
                        }

                        /* Stage 3: Full SHA-256. */
                        if (!fa->has_full) {
                            fa->has_full = dl_sha256_file_full_w(fa->path, cancel_flag, fa->full_hash);
                        }
                        if (!fb->has_full) {
                            fb->has_full = dl_sha256_file_full_w(fb->path, cancel_flag, fb->full_hash);
                        }
                        if (!fa->has_full || !fb->has_full) continue;
                        if (memcmp(fa->full_hash, fb->full_hash, DL_SHA256_DIGEST_SIZE) != 0) {
                            continue;
                        }

                        /* Stage 4: Final byte-for-byte memcmp in 64 KB chunks. */
                        if (files_byte_equal(fa->path, fb->path, cancel_flag)) {
                            used[b] = true;
                            matches[mcount++] = start + b;
                        }
                    }

                    if (mcount >= 2) {
                        used[a] = true;
                        DL_DupGroup g;
                        memset(&g, 0, sizeof(g));
                        g.file_size         = cl.items[matches[0]].size;
                        g.reclaimable_bytes = g.file_size * (uint64_t)(mcount - 1);
                        g.count             = mcount;
                        g.files             = (DL_DupFile *)calloc(mcount, sizeof(DL_DupFile));
                        if (g.files) {
                            for (size_t k = 0; k < mcount; k++) {
                                g.files[k].path           = dup_w(cl.items[matches[k]].path);
                                g.files[k].last_write_utc = cl.items[matches[k]].last_write;
                            }
                            dup_push_group(out_result, &gcap, &g);
                        }
                    }
                    free(matches);
                }
                free(used);
            }
        }
        start = end;
    }

    if (out_result->groups_len > 1) {
        qsort(out_result->groups, out_result->groups_len, sizeof(DL_DupGroup), cmp_dup_group_desc);
    }
    out_result->was_cancelled = cl.cancelled;
    cand_free(&cl);
    return !out_result->was_cancelled;
}

void dl_dup_result_free(DL_DupResult *res) {
    if (!res) return;
    for (size_t i = 0; i < res->groups_len; i++) {
        for (size_t j = 0; j < res->groups[i].count; j++) {
            free(res->groups[i].files[j].path);
        }
        free(res->groups[i].files);
    }
    free(res->groups);
    memset(res, 0, sizeof(*res));
}
