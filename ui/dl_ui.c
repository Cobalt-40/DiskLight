#include "dl_ui.h"
#include "dl_theme.h"

#include "dl_types.h"
#include "dl_format.h"
#include "dl_safety.h"
#include "dl_system.h"
#include "dl_scanner.h"
#include "dl_quarantine.h"
#include "dl_config.h"
#include "strings_en.h"

#include <commctrl.h>
#include <objbase.h>
#include <shellapi.h>
#include <shobjidl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define IDI_DISKLIGHT_ICON 101

/* Custom window messages posted by background worker threads. */
#define WM_APP_SCAN_PROGRESS (WM_APP + 1)
#define WM_APP_SCAN_DONE     (WM_APP + 2)
#define WM_APP_MOVE_DONE     (WM_APP + 3)

/* Control IDs */
enum {
    IDC_BTN_ADMIN = 1001,
    IDC_BTN_Q,
    IDC_BTN_SETTINGS,
    IDC_BTN_BANNER_OPEN_Q,
    IDC_BTN_BANNER_RECHECK,
    IDC_RADIO_LIGHT,
    IDC_RADIO_DEEP,
    IDC_RADIO_CUSTOM,
    IDC_CHK_C_TEMP,
    IDC_CHK_C_CACHES,
    IDC_CHK_C_DUMPS,
    IDC_CHK_C_INSTALLERS,
    IDC_CHK_C_LARGE,
    IDC_CHK_C_INFO,
    IDC_CHK_C_DUPS,
    IDC_BTN_START_SCAN,
    IDC_BTN_CANCEL_SCAN,
    IDC_PROGRESS_SCAN,
    /* Stage 2 Review */
    IDC_PILL_ALL,
    IDC_PILL_SAFE,
    IDC_PILL_CHECK,
    IDC_PILL_INFO,
    IDC_PILL_SKIPPED,
    IDC_EDIT_FILTER,
    IDC_BTN_SEL_SAFE,
    IDC_BTN_SEL_NONE,
    IDC_LIST_MAIN,
    IDC_BTN_INS_OPEN,
    IDC_BTN_INS_COPY_CMD,
    IDC_BTN_INS_RECHECK,
    IDC_BTN_BACK_MODES,
    IDC_BTN_PREVIEW,
    IDC_BTN_MOVE,
    /* Stage 3 Quarantine */
    IDC_COMBO_Q_GROUP,
    IDC_COMBO_Q_AUTO,
    IDC_BTN_Q_BACK_SCAN,
    IDC_BTN_Q_RESTORE,
    IDC_BTN_Q_DELETE,
    IDC_BTN_Q_EMPTY_ALL,
    /* Context menu */
    IDM_CTX_OPEN = 2001,
    IDM_CTX_COPY_PATH,
    IDM_CTX_COPY_CMD,
    IDM_CTX_RESTORE,
    IDM_CTX_EXCLUDE,
    /* Settings dialog */
    IDC_SET_OPEN_DIR = 3000,
    IDC_SET_DEST_Q = 3001,
    IDC_SET_DEST_RB,
    IDC_SET_OLD_DAYS,
    IDC_SET_LARGE_MB,
    IDC_SET_LARGE_DAYS,
    IDC_SET_WARN_GB,
    IDC_SET_EXCL_LIST,
    IDC_SET_EXCL_ADD,
    IDC_SET_EXCL_REMOVE,
    IDC_SET_SAVE,
    IDC_SET_CANCEL
};

typedef enum UIStage {
    STAGE_LAUNCH = 0,
    STAGE_REVIEW = 1,
    STAGE_QUARANTINE = 2
} UIStage;

typedef enum ReviewFilter {
    RF_ALL = 0,
    RF_SAFE,
    RF_CHECK,
    RF_INFO,
    RF_SKIPPED
} ReviewFilter;

typedef struct DisplayRow {
    bool   is_group;
    bool   is_quarantine;
    bool   is_more_notice; /* muted "... and N more files" row when capped at 250 */
    size_t more_count;
    size_t group_idx;      /* index into scan.groups or q_groups */
    size_t file_idx;       /* index into scan.groups[g].files or qlist.items */
} DisplayRow;

typedef struct QGroupView {
    wchar_t  key[128];
    wchar_t  title[256];
    uint64_t total_bytes;
    size_t  *item_indices;
    size_t   len;
    size_t   cap;
    bool     expanded;
} QGroupView;

typedef struct ScanProgressMsg {
    wchar_t  path[260];
    uint64_t files_seen;
    uint64_t bytes_seen;
} ScanProgressMsg;

typedef struct AppState {
    HWND        hwnd;
    HWND        hwnd_list;
    HINSTANCE   hinst;
    UINT        dpi;
    HFONT       font_ui;
    HFONT       font_bold;
    HFONT       font_title;
    HFONT       font_small;
    HBRUSH      br_white;
    HBRUSH      br_strip;
    HBRUSH      br_accent;
    HBRUSH      br_amber_hatch;
    HBRUSH      br_amber_bg;

    /* Core state */
    DL_Config       cfg;
    DL_DriveInfo    drives[DL_MAX_DRIVES];
    size_t          drive_count;
    size_t          active_drive;
    bool            is_elevated;
    uint32_t        running_mask;
    bool            recheck_still_running;
    UIStage         stage;
    DL_ScanMode     mode;
    uint32_t        custom_mask;
    ReviewFilter    review_filter;
    wchar_t         filter_text[128];

    /* Scan result + check states */
    DL_ScanResult   scan;
    bool           *grp_expanded;
    bool          **file_checked;
    bool            has_scan;

    /* Quarantine state */
    DL_QList        qlist;
    bool           *q_checked;
    QGroupView     *q_groups;
    size_t          q_groups_len;
    DL_QuarantineGroupBy q_group_by;
    uint64_t        q_total_bytes;

    /* Display rows for custom list pane */
    DisplayRow     *rows;
    size_t          rows_len;
    size_t          rows_cap;
    int             selected_row;
    int             hover_row;
    int             scroll_y;
    int             row_height;

    /* Worker thread */
    HANDLE          worker;
    volatile LONG   cancel_flag;
    bool            is_scanning;
    bool            is_moving;
    wchar_t         progress_text[280];
    DL_ScanResult   pending_scan;
    DL_QMoveResult  pending_move;
    DL_QItemToMove *pending_move_items;
    size_t          pending_move_count;

    /* Layout rects for painted regions */
    RECT            rc_top;
    RECT            rc_drive_bar;
    RECT            rc_drive_hit; /* full clickable label + bar region */
    RECT            rc_inspector;
    RECT            rc_status_bar;
    int             progress_text_y;

    /* Controls */
    HWND c_btn_admin, c_btn_q, c_btn_settings;
    HWND c_btn_banner_open_q, c_btn_banner_recheck;
    HWND c_r_light, c_r_deep, c_r_custom;
    HWND c_chk_temp, c_chk_caches, c_chk_dumps, c_chk_inst, c_chk_large, c_chk_info, c_chk_dups;
    HWND c_btn_start, c_btn_cancel, c_progress;
    HWND c_pill_all, c_pill_safe, c_pill_check, c_pill_info, c_pill_skipped;
    HWND c_edit_filter, c_btn_sel_safe, c_btn_sel_none;
    HWND c_btn_ins_open, c_btn_ins_cmd, c_btn_ins_recheck;
    HWND c_btn_back_modes, c_btn_preview, c_btn_move;
    HWND c_combo_q_group, c_combo_q_auto;
    HWND c_btn_q_back, c_btn_q_restore, c_btn_q_delete, c_btn_q_empty;
} AppState;

static AppState *g_app = NULL;
static const wchar_t *kMainClass = L"DiskLightMainWnd";
static const wchar_t *kListClass = L"DiskLightListPane";
static const wchar_t *kSetClass  = L"DiskLightSettingsDlg";

/* --- Helpers --- */

static void rebuild_fonts(AppState *s) {
    if (s->font_ui)    DeleteObject(s->font_ui);
    if (s->font_bold)  DeleteObject(s->font_bold);
    if (s->font_title) DeleteObject(s->font_title);
    if (s->font_small) DeleteObject(s->font_small);

    int h_ui    = -dl_scale(13, s->dpi);
    int h_title = -dl_scale(19, s->dpi);
    int h_small = -dl_scale(11, s->dpi);

    s->font_ui    = CreateFontW(h_ui, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
    s->font_bold  = CreateFontW(h_ui, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
                                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
    s->font_title = CreateFontW(h_title, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
                                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
    s->font_small = CreateFontW(h_small, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
    s->row_height = dl_scale(28, s->dpi);
}

static void set_ctrl_font(HWND h, HFONT f) {
    if (h) SendMessageW(h, WM_SETFONT, (WPARAM)f, TRUE);
}

static void copy_text_to_clipboard(HWND hwnd, const wchar_t *text) {
    if (!text || text[0] == L'\0') return;
    if (!OpenClipboard(hwnd)) return;
    EmptyClipboard();
    size_t bytes = (wcslen(text) + 1) * sizeof(wchar_t);
    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (mem) {
        void *p = GlobalLock(mem);
        if (p) {
            memcpy(p, text, bytes);
            GlobalUnlock(mem);
            SetClipboardData(CF_UNICODETEXT, mem);
        } else {
            GlobalFree(mem);
        }
    }
    CloseClipboard();
}

static void open_in_explorer(const wchar_t *path) {
    if (!path || path[0] == L'\0') return;
    DWORD attrs = GetFileAttributesW(path);
    if (attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_DIRECTORY)) {
        wchar_t arg[4200];
        if (dl_wcs_copy(arg, 4200, L"/select,\"") &&
            dl_wcs_append(arg, 4200, path) &&
            dl_wcs_append(arg, 4200, L"\"")) {
            ShellExecuteW(NULL, L"open", L"explorer.exe", arg, NULL, SW_SHOWNORMAL);
            return;
        }
    }
    ShellExecuteW(NULL, L"open", L"explorer.exe", path, NULL, SW_SHOWNORMAL);
}

static void gather_q_roots(AppState *s, wchar_t roots_buf[DL_MAX_DRIVES][MAX_PATH * 2],
                           const wchar_t *root_ptrs[DL_MAX_DRIVES], size_t *out_count) {
    size_t n = 0;
    for (size_t i = 0; i < s->drive_count && n < DL_MAX_DRIVES; i++) {
        if (dl_quarantine_root_for_drive(s->drives[i].root[0], s->cfg.data_dir,
                                         roots_buf[n], MAX_PATH * 2)) {
            root_ptrs[n] = roots_buf[n];
            n++;
        }
    }
    *out_count = n;
}

static void free_q_groups(AppState *s) {
    for (size_t i = 0; i < s->q_groups_len; i++) {
        free(s->q_groups[i].item_indices);
    }
    free(s->q_groups);
    s->q_groups = NULL;
    s->q_groups_len = 0;
}

static void rebuild_q_groups(AppState *s) {
    free_q_groups(s);
    if (s->qlist.len == 0) return;

    dl_quarantine_sort_list(&s->qlist, s->q_group_by);

    size_t cap = 16;
    s->q_groups = (QGroupView *)calloc(cap, sizeof(QGroupView));
    if (!s->q_groups) return;

    FILETIME now_ft;
    GetSystemTimeAsFileTime(&now_ft);

    for (size_t i = 0; i < s->qlist.len; i++) {
        const DL_QEntry *e = &s->qlist.items[i];
        wchar_t key[128], title[256];
        if (s->q_group_by == DL_QGROUP_CATEGORY) {
            swprintf(key, 128, L"cat_%d_%ls", (int)e->category, e->title ? e->title : L"");
            dl_wcs_copy(title, 256, (e->title && e->title[0]) ? e->title : L"Quarantined Files");
        } else if (s->q_group_by == DL_QGROUP_SESSION) {
            dl_wcs_copy(key, 128, e->batch_id ? e->batch_id : L"session");
            const wchar_t *mname = (e->mode == DL_MODE_LIGHT) ? L"Light" :
                                   (e->mode == DL_MODE_DEEP) ? L"Deep" : L"Custom";
            swprintf(title, 256, L"Session %ls (%ls)", e->batch_id ? e->batch_id : L"", mname);
        } else {
            uint64_t ticks = (e->moved_unix_sec + 11644473600ULL) * 10000000ULL;
            FILETIME ft = { (DWORD)(ticks & 0xFFFFFFFFULL), (DWORD)(ticks >> 32) };
            wchar_t dt[64];
            dl_format_filetime_friendly(ft, now_ft, dt, 64);
            dl_wcs_copy(key, 128, dt);
            dl_wcs_copy(title, 256, dt);
        }

        size_t found = s->q_groups_len;
        for (size_t g = 0; g < s->q_groups_len; g++) {
            if (CompareStringOrdinal(s->q_groups[g].key, -1, key, -1, TRUE) == CSTR_EQUAL) {
                found = g;
                break;
            }
        }
        if (found == s->q_groups_len) {
            if (s->q_groups_len == cap) {
                cap *= 2;
                QGroupView *nb = (QGroupView *)realloc(s->q_groups, cap * sizeof(QGroupView));
                if (!nb) break;
                s->q_groups = nb;
            }
            QGroupView *gv = &s->q_groups[s->q_groups_len++];
            memset(gv, 0, sizeof(*gv));
            dl_wcs_copy(gv->key, 128, key);
            dl_wcs_copy(gv->title, 256, title);
            gv->expanded = true;
        }
        QGroupView *gv = &s->q_groups[found];
        if (gv->len == gv->cap) {
            size_t nc = (gv->cap == 0) ? 16 : (gv->cap * 2);
            size_t *ni = (size_t *)realloc(gv->item_indices, nc * sizeof(size_t));
            if (!ni) continue;
            gv->item_indices = ni;
            gv->cap = nc;
        }
        gv->item_indices[gv->len++] = i;
        gv->total_bytes += e->size_bytes;
    }
}

static void refresh_drives_and_quarantine(AppState *s) {
    wchar_t prev_root = (s->active_drive < s->drive_count) ? s->drives[s->active_drive].root[0] : L'\0';
    s->drive_count = dl_drives_enumerate(s->drives, DL_MAX_DRIVES);
    s->active_drive = 0;
    for (size_t i = 0; i < s->drive_count; i++) {
        if (prev_root != L'\0' && s->drives[i].root[0] == prev_root) {
            s->active_drive = i;
            break;
        }
        if (prev_root == L'\0' && s->drives[i].is_system_drive) {
            s->active_drive = i;
        }
    }

    wchar_t roots_buf[DL_MAX_DRIVES][MAX_PATH * 2];
    const wchar_t *root_ptrs[DL_MAX_DRIVES];
    size_t rc = 0;
    gather_q_roots(s, roots_buf, root_ptrs, &rc);

    dl_q_list_free(&s->qlist);
    free(s->q_checked);
    s->q_checked = NULL;
    dl_quarantine_load_roots(root_ptrs, rc, &s->qlist);
    s->q_total_bytes = s->qlist.total_bytes;
    if (s->qlist.len > 0) {
        s->q_checked = (bool *)calloc(s->qlist.len, sizeof(bool));
    }

    /* Per-drive Quarantine totals for striped amber segment inside drive bar. */
    for (size_t d = 0; d < s->drive_count; d++) {
        uint64_t qsum = 0;
        for (size_t i = 0; i < s->qlist.len; i++) {
            if (s->qlist.items[i].original_path &&
                s->qlist.items[i].original_path[0] == s->drives[d].root[0]) {
                qsum += s->qlist.items[i].size_bytes;
            }
        }
        s->drives[d].quarantine_bytes = qsum;
    }

    rebuild_q_groups(s);
}

static void free_scan_ui_state(AppState *s) {
    if (s->file_checked) {
        for (size_t i = 0; i < s->scan.groups_len; i++) {
            free(s->file_checked[i]);
        }
        free(s->file_checked);
        s->file_checked = NULL;
    }
    free(s->grp_expanded);
    s->grp_expanded = NULL;
    dl_scan_result_free(&s->scan);
    s->has_scan = false;
}

static void init_scan_check_state(AppState *s) {
    free(s->grp_expanded);
    s->grp_expanded = NULL;
    if (s->scan.groups_len == 0) return;

    s->grp_expanded = (bool *)calloc(s->scan.groups_len, sizeof(bool));
    s->file_checked = (bool **)calloc(s->scan.groups_len, sizeof(bool *));
    for (size_t i = 0; i < s->scan.groups_len; i++) {
        const DL_ScanGroup *g = &s->scan.groups[i];
        if (g->files_len > 0) {
            s->file_checked[i] = (bool *)malloc(g->files_len * sizeof(bool));
            bool def = (!g->is_info_only && g->risk != DL_RISK_IN_USE && g->checked_default);
            for (size_t j = 0; j < g->files_len; j++) {
                s->file_checked[i][j] = def;
            }
        }
    }
}

/* 0 = unchecked, 1 = partial, 2 = checked */
static int get_group_check_state(const AppState *s, size_t gidx) {
    const DL_ScanGroup *g = &s->scan.groups[gidx];
    if (g->is_info_only || g->risk == DL_RISK_IN_USE || g->files_len == 0 || !s->file_checked[gidx]) {
        return 0;
    }
    size_t checked = 0;
    for (size_t j = 0; j < g->files_len; j++) {
        if (s->file_checked[gidx][j]) checked++;
    }
    if (checked == 0) return 0;
    if (checked == g->files_len) return 2;
    return 1;
}

static int get_qgroup_check_state(const AppState *s, size_t qgidx) {
    const QGroupView *gv = &s->q_groups[qgidx];
    if (!s->q_checked || gv->len == 0) return 0;
    size_t c = 0;
    for (size_t i = 0; i < gv->len; i++) {
        if (s->q_checked[gv->item_indices[i]]) c++;
    }
    if (c == 0) return 0;
    if (c == gv->len) return 2;
    return 1;
}

static void calc_review_selection(const AppState *s, uint64_t *out_bytes, uint64_t *out_files) {
    uint64_t b = 0, f = 0;
    for (size_t i = 0; i < s->scan.groups_len; i++) {
        const DL_ScanGroup *g = &s->scan.groups[i];
        if (g->is_info_only || g->risk == DL_RISK_IN_USE || !s->file_checked || !s->file_checked[i]) {
            continue;
        }
        for (size_t j = 0; j < g->files_len; j++) {
            if (s->file_checked[i][j]) {
                b += g->files[j].disk_bytes;
                f++;
            }
        }
    }
    if (out_bytes) *out_bytes = b;
    if (out_files) *out_files = f;
}

static void calc_q_selection(const AppState *s, uint64_t *out_bytes, uint64_t *out_files) {
    uint64_t b = 0, f = 0;
    if (s->q_checked) {
        for (size_t i = 0; i < s->qlist.len; i++) {
            if (s->q_checked[i]) {
                b += s->qlist.items[i].size_bytes;
                f++;
            }
        }
    }
    if (out_bytes) *out_bytes = b;
    if (out_files) *out_files = f;
}

static const wchar_t *path_basename_ptr(const wchar_t *path) {
    if (!path) return L"";
    const wchar_t *sep = wcsrchr(path, L'\\');
    return sep ? (sep + 1) : path;
}

static bool wstr_icontains(const wchar_t *hay, const wchar_t *needle) {
    if (!needle || needle[0] == L'\0') return true;
    if (!hay) return false;
    size_t hlen = wcslen(hay), nlen = wcslen(needle);
    if (nlen > hlen) return false;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        if (CompareStringOrdinal(hay + i, (int)nlen, needle, (int)nlen, TRUE) == CSTR_EQUAL) {
            return true;
        }
    }
    return false;
}

static void trim_wstr(wchar_t *s) {
    if (!s) return;
    size_t start = 0;
    while (s[start] == L' ' || s[start] == L'\t') start++;
    if (start > 0) {
        size_t len = wcslen(s + start);
        wmemmove(s, s + start, len + 1);
    }
    size_t len = wcslen(s);
    while (len > 0 && (s[len - 1] == L' ' || s[len - 1] == L'\t')) {
        s[--len] = L'\0';
    }
}

static void rows_push(AppState *s, DisplayRow r) {
    if (s->rows_len == s->rows_cap) {
        size_t nc = (s->rows_cap == 0) ? 128 : (s->rows_cap * 2);
        DisplayRow *nb = (DisplayRow *)realloc(s->rows, nc * sizeof(DisplayRow));
        if (!nb) return;
        s->rows = nb;
        s->rows_cap = nc;
    }
    s->rows[s->rows_len++] = r;
}

static void rebuild_display_rows(AppState *s) {
    s->rows_len = 0;
    if (s->stage == STAGE_REVIEW) {
        for (size_t i = 0; i < s->scan.groups_len; i++) {
            const DL_ScanGroup *g = &s->scan.groups[i];
            if (s->review_filter == RF_SAFE && g->risk != DL_RISK_SAFE) continue;
            if (s->review_filter == RF_CHECK && g->risk != DL_RISK_CHECK) continue;
            if (s->review_filter == RF_INFO && g->risk != DL_RISK_INFO) continue;
            if (s->review_filter == RF_SKIPPED && g->risk != DL_RISK_IN_USE && g->skipped_count == 0) continue;

            bool title_hit = wstr_icontains(g->title, s->filter_text);
            if (!title_hit && s->filter_text[0] != L'\0') {
                bool any_file_hit = false;
                for (size_t j = 0; j < g->files_len; j++) {
                    /* Match filename only (avoids matching C:\Users\<username>\ on every row). */
                    if (wstr_icontains(path_basename_ptr(g->files[j].path), s->filter_text)) {
                        any_file_hit = true;
                        break;
                    }
                }
                if (!any_file_hit) continue;
            }

            DisplayRow gr = { true, false, false, 0, i, 0 };
            rows_push(s, gr);

            if (s->grp_expanded && s->grp_expanded[i]) {
                size_t shown = 0;
                size_t matched_total = 0;
                for (size_t j = 0; j < g->files_len; j++) {
                    if (!title_hit && !wstr_icontains(path_basename_ptr(g->files[j].path), s->filter_text)) continue;
                    matched_total++;
                    if (shown < 250) {
                        DisplayRow fr = { false, false, false, 0, i, j };
                        rows_push(s, fr);
                        shown++;
                    }
                }
                if (matched_total > shown) {
                    DisplayRow mr = { false, false, true, matched_total - shown, i, 0 };
                    rows_push(s, mr);
                }
            }
        }
    } else if (s->stage == STAGE_QUARANTINE) {
        for (size_t g = 0; g < s->q_groups_len; g++) {
            DisplayRow gr = { true, true, false, 0, g, 0 };
            rows_push(s, gr);
            if (s->q_groups[g].expanded) {
                size_t limit = s->q_groups[g].len;
                if (limit > 250) limit = 250;
                for (size_t k = 0; k < limit; k++) {
                    DisplayRow fr = { false, true, false, 0, g, s->q_groups[g].item_indices[k] };
                    rows_push(s, fr);
                }
                if (s->q_groups[g].len > limit) {
                    DisplayRow mr = { false, true, true, s->q_groups[g].len - limit, g, 0 };
                    rows_push(s, mr);
                }
            }
        }
    }

    if (s->selected_row >= (int)s->rows_len) {
        s->selected_row = (int)s->rows_len - 1;
    }
    if (s->selected_row < 0 && s->rows_len > 0) {
        s->selected_row = 0;
    }

    if (s->hwnd_list) {
        RECT rc;
        GetClientRect(s->hwnd_list, &rc);
        int content_h = (int)s->rows_len * s->row_height;
        int page_h = rc.bottom - rc.top;
        if (s->scroll_y > content_h - page_h) s->scroll_y = content_h - page_h;
        if (s->scroll_y < 0) s->scroll_y = 0;

        SCROLLINFO si;
        memset(&si, 0, sizeof(si));
        si.cbSize = sizeof(si);
        si.fMask = SIF_RANGE | SIF_PAGE | SIF_POS;
        si.nMin = 0;
        si.nMax = content_h > 0 ? content_h - 1 : 0;
        si.nPage = page_h > 0 ? (UINT)page_h : 1;
        si.nPos = s->scroll_y;
        SetScrollInfo(s->hwnd_list, SB_VERT, &si, TRUE);
        InvalidateRect(s->hwnd_list, NULL, FALSE);
    }
}

static void update_dynamic_labels(AppState *s) {
    /* Top strip buttons */
    if (s->is_elevated) {
        ShowWindow(s->c_btn_admin, SW_HIDE);
    } else {
        ShowWindow(s->c_btn_admin, SW_SHOW);
        SetWindowTextW(s->c_btn_admin, L"Restart as Admin");
        SendMessageW(s->c_btn_admin, BCM_SETSHIELD, 0, TRUE);
        EnableWindow(s->c_btn_admin, TRUE);
    }
    if (s->q_total_bytes > 0) {
        wchar_t qb[32], label[64];
        dl_format_bytes(s->q_total_bytes, qb, 32);
        swprintf(label, 64, L"Quarantine (%ls)", qb);
        SetWindowTextW(s->c_btn_q, label);
    } else {
        SetWindowTextW(s->c_btn_q, L"Quarantine");
    }

    /* Stage 1 CTA */
    const wchar_t *cta = (s->mode == DL_MODE_LIGHT) ? L"Start Light Scan" :
                         (s->mode == DL_MODE_DEEP)  ? L"Start Deep Scan" :
                                                      L"Start Custom Scan";
    SetWindowTextW(s->c_btn_start, cta);
    EnableWindow(s->c_btn_start, (s->mode != DL_MODE_CUSTOM) || (s->custom_mask != 0));

    /* Stage 2 filter pills & Move button */
    if (s->stage == STAGE_REVIEW) {
        wchar_t b_all[32], b_safe[32], b_chk[32], b_info[32], b_skip[32], lbl[64];
        uint64_t all_b = s->scan.total_safe_bytes + s->scan.total_check_bytes + s->scan.total_info_bytes;
        dl_format_bytes(all_b, b_all, 32);
        dl_format_bytes(s->scan.total_safe_bytes, b_safe, 32);
        dl_format_bytes(s->scan.total_check_bytes, b_chk, 32);
        dl_format_bytes(s->scan.total_info_bytes, b_info, 32);
        uint64_t inuse_b = s->scan.total_skipped_bytes;
        for (size_t i = 0; i < s->scan.groups_len; i++) {
            if (s->scan.groups[i].risk == DL_RISK_IN_USE) inuse_b += s->scan.groups[i].disk_bytes;
        }
        dl_format_bytes(inuse_b, b_skip, 32);

        swprintf(lbl, 64, L"All %ls", b_all);       SetWindowTextW(s->c_pill_all, lbl);
        swprintf(lbl, 64, L"Safe %ls", b_safe);     SetWindowTextW(s->c_pill_safe, lbl);
        swprintf(lbl, 64, L"Check %ls", b_chk);     SetWindowTextW(s->c_pill_check, lbl);
        swprintf(lbl, 64, L"Info %ls", b_info);     SetWindowTextW(s->c_pill_info, lbl);
        swprintf(lbl, 64, L"Skipped %ls", b_skip);  SetWindowTextW(s->c_pill_skipped, lbl);

        uint64_t sb = 0, sf = 0;
        calc_review_selection(s, &sb, &sf);
        wchar_t sb_s[32], mv_lbl[64];
        dl_format_bytes(sb, sb_s, 32);
        swprintf(mv_lbl, 64, L"Move %ls \x2192", sb_s);
        SetWindowTextW(s->c_btn_move, mv_lbl);
        EnableWindow(s->c_btn_move, sf > 0 && !s->is_moving);
        EnableWindow(s->c_btn_preview, sf > 0 && !s->is_moving);

        /* Inspector buttons */
        bool show_open = false, show_cmd = false, show_recheck = false;
        if (s->selected_row >= 0 && s->selected_row < (int)s->rows_len) {
            const DisplayRow *r = &s->rows[s->selected_row];
            const DL_ScanGroup *g = &s->scan.groups[r->group_idx];
            show_open = (g->source_folder && g->source_folder[0] != L'\0') || !r->is_group;
            show_cmd  = (g->copy_command && g->copy_command[0] != L'\0');
            show_recheck = (g->risk == DL_RISK_IN_USE);
        }
        ShowWindow(s->c_btn_ins_open, show_open ? SW_SHOW : SW_HIDE);
        ShowWindow(s->c_btn_ins_cmd, show_cmd ? SW_SHOW : SW_HIDE);
        ShowWindow(s->c_btn_ins_recheck, show_recheck ? SW_SHOW : SW_HIDE);
    }

    if (s->stage == STAGE_QUARANTINE) {
        uint64_t qb = 0, qf = 0;
        calc_q_selection(s, &qb, &qf);
        wchar_t qb_s[32], all_s[32], lbl[64];
        dl_format_bytes(qb, qb_s, 32);
        dl_format_bytes(s->q_total_bytes, all_s, 32);
        swprintf(lbl, 64, L"Delete Selected (%ls)", qb_s);
        SetWindowTextW(s->c_btn_q_delete, lbl);
        swprintf(lbl, 64, L"Empty All (%ls)", all_s);
        SetWindowTextW(s->c_btn_q_empty, lbl);
        EnableWindow(s->c_btn_q_restore, qf > 0);
        EnableWindow(s->c_btn_q_delete, qf > 0);
        EnableWindow(s->c_btn_q_empty, s->qlist.len > 0);

        bool show_open = (s->selected_row >= 0 && s->selected_row < (int)s->rows_len &&
                          !s->rows[s->selected_row].is_more_notice);
        ShowWindow(s->c_btn_ins_open, show_open ? SW_SHOW : SW_HIDE);
        ShowWindow(s->c_btn_ins_cmd, SW_HIDE);
        ShowWindow(s->c_btn_ins_recheck, SW_HIDE);
    }
}

static void show_ctrl(HWND h, bool visible) {
    if (h) ShowWindow(h, visible ? SW_SHOW : SW_HIDE);
}

static void layout_controls(AppState *s) {
    RECT rc;
    GetClientRect(s->hwnd, &rc);
    int w = rc.right - rc.left;
    int h = rc.bottom - rc.top;
    UINT d = s->dpi;

    int top_h = dl_scale(50, d);
    SetRect(&s->rc_top, 0, 0, w, top_h);

    /* Top strip right buttons (hide Restart as Admin completely once elevated) */
    int bh = dl_scale(30, d);
    int by = (top_h - bh) / 2;
    int bw_gear = dl_scale(36, d);
    int bw_q    = (s->q_total_bytes > 0) ? dl_scale(158, d) : dl_scale(102, d);
    int rx = w - dl_scale(14, d);
    rx -= bw_gear; MoveWindow(s->c_btn_settings, rx, by, bw_gear, bh, TRUE);
    rx -= dl_scale(8, d) + bw_q; MoveWindow(s->c_btn_q, rx, by, bw_q, bh, TRUE);
    if (!s->is_elevated) {
        int bw_adm = dl_scale(148, d);
        rx -= dl_scale(8, d) + bw_adm;
        MoveWindow(s->c_btn_admin, rx, by, bw_adm, bh, TRUE);
    }

    /* Drive bar visual rect + generous hit rect covering caption & bar */
    int bar_x = dl_scale(132, d);
    int bar_max_r = rx - dl_scale(16, d);
    int bar_w = bar_max_r - bar_x;
    if (bar_w > dl_scale(340, d)) bar_w = dl_scale(340, d);
    if (bar_w < dl_scale(110, d)) bar_w = dl_scale(110, d);
    SetRect(&s->rc_drive_bar, bar_x, by + dl_scale(10, d), bar_x + bar_w, by + dl_scale(24, d));
    SetRect(&s->rc_drive_hit, bar_x - dl_scale(6, d), dl_scale(2, d), bar_x + bar_w + dl_scale(6, d), top_h - dl_scale(2, d));

    bool st1 = (s->stage == STAGE_LAUNCH);
    bool st2 = (s->stage == STAGE_REVIEW);
    bool st3 = (s->stage == STAGE_QUARANTINE);

    /* Stage 1 controls */
    int lx = dl_scale(48, d);
    int y = top_h + dl_scale(14, d);
    bool has_q_banner = st1 && (s->q_total_bytes > 0);
    bool has_run_banner = st1 && (s->running_mask != DL_APP_NONE);

    show_ctrl(s->c_btn_banner_open_q, has_q_banner);
    if (has_q_banner) {
        MoveWindow(s->c_btn_banner_open_q, w - dl_scale(178, d), y + dl_scale(4, d), dl_scale(140, d), dl_scale(28, d), TRUE);
        y += dl_scale(44, d);
    }
    show_ctrl(s->c_btn_banner_recheck, has_run_banner);
    if (has_run_banner) {
        MoveWindow(s->c_btn_banner_recheck, w - dl_scale(138, d), y + dl_scale(4, d), dl_scale(100, d), dl_scale(28, d), TRUE);
        y += dl_scale(44, d);
    }

    int radio_y = y + dl_scale(56, d);
    int rw = w - lx * 2;
    show_ctrl(s->c_r_light, st1);
    show_ctrl(s->c_r_deep, st1);
    show_ctrl(s->c_r_custom, st1);
    MoveWindow(s->c_r_light,  lx, radio_y, rw, dl_scale(28, d), TRUE);
    MoveWindow(s->c_r_deep,   lx, radio_y + dl_scale(36, d), rw, dl_scale(28, d), TRUE);
    MoveWindow(s->c_r_custom, lx, radio_y + dl_scale(72, d), rw, dl_scale(28, d), TRUE);

    bool show_cust = st1 && (s->mode == DL_MODE_CUSTOM);
    int cy = radio_y + dl_scale(104, d);
    show_ctrl(s->c_chk_temp, show_cust);
    show_ctrl(s->c_chk_caches, show_cust);
    show_ctrl(s->c_chk_dumps, show_cust);
    show_ctrl(s->c_chk_inst, show_cust);
    show_ctrl(s->c_chk_large, show_cust);
    show_ctrl(s->c_chk_info, show_cust);
    show_ctrl(s->c_chk_dups, show_cust);
    if (show_cust) {
        int col2 = lx + dl_scale(270, d);
        MoveWindow(s->c_chk_temp,   lx + dl_scale(24, d), cy, dl_scale(230, d), dl_scale(24, d), TRUE);
        MoveWindow(s->c_chk_caches, lx + dl_scale(24, d), cy + dl_scale(26, d), dl_scale(230, d), dl_scale(24, d), TRUE);
        MoveWindow(s->c_chk_dumps,  lx + dl_scale(24, d), cy + dl_scale(52, d), dl_scale(230, d), dl_scale(24, d), TRUE);
        MoveWindow(s->c_chk_dups,   lx + dl_scale(24, d), cy + dl_scale(78, d), dl_scale(230, d), dl_scale(24, d), TRUE);
        MoveWindow(s->c_chk_inst,   col2, cy, dl_scale(250, d), dl_scale(24, d), TRUE);
        MoveWindow(s->c_chk_large,  col2, cy + dl_scale(26, d), dl_scale(250, d), dl_scale(24, d), TRUE);
        MoveWindow(s->c_chk_info,   col2, cy + dl_scale(52, d), dl_scale(250, d), dl_scale(24, d), TRUE);
        cy += dl_scale(116, d);
    } else {
        cy += dl_scale(18, d);
    }

    show_ctrl(s->c_btn_start, st1 && !s->is_scanning);
    show_ctrl(s->c_progress,  st1 && s->is_scanning);
    show_ctrl(s->c_btn_cancel, st1 && s->is_scanning);
    MoveWindow(s->c_btn_start, lx, cy, dl_scale(200, d), dl_scale(38, d), TRUE);
    MoveWindow(s->c_progress,  lx, cy + dl_scale(6, d), dl_scale(340, d), dl_scale(22, d), TRUE);
    MoveWindow(s->c_btn_cancel, lx + dl_scale(352, d), cy + dl_scale(2, d), dl_scale(96, d), dl_scale(30, d), TRUE);
    s->progress_text_y = cy + dl_scale(36, d);

    /* Stage 2 controls */
    show_ctrl(s->c_pill_all, st2);
    show_ctrl(s->c_pill_safe, st2);
    show_ctrl(s->c_pill_check, st2);
    show_ctrl(s->c_pill_info, st2);
    show_ctrl(s->c_pill_skipped, st2);
    show_ctrl(s->c_edit_filter, st2);
    show_ctrl(s->c_btn_sel_safe, st2);
    show_ctrl(s->c_btn_sel_none, st2);
    show_ctrl(s->c_btn_back_modes, st2);
    show_ctrl(s->c_btn_preview, st2);
    show_ctrl(s->c_btn_move, st2);

    /* Stage 3 controls */
    show_ctrl(s->c_combo_q_group, st3);
    show_ctrl(s->c_combo_q_auto, st3);
    show_ctrl(s->c_btn_q_back, st3);
    show_ctrl(s->c_btn_q_restore, st3);
    show_ctrl(s->c_btn_q_delete, st3);
    show_ctrl(s->c_btn_q_empty, st3);

    int split_top = top_h;
    int status_h = dl_scale(54, d);
    SetRect(&s->rc_status_bar, 0, h - status_h, w, h);

    if (st2) {
        int px = dl_scale(14, d);
        int py = top_h + dl_scale(10, d);
        int pw = dl_scale(112, d);
        int ph = dl_scale(28, d);
        MoveWindow(s->c_pill_all,     px, py, pw, ph, TRUE); px += pw + dl_scale(6, d);
        MoveWindow(s->c_pill_safe,    px, py, pw, ph, TRUE); px += pw + dl_scale(6, d);
        MoveWindow(s->c_pill_check,   px, py, pw, ph, TRUE); px += pw + dl_scale(6, d);
        MoveWindow(s->c_pill_info,    px, py, pw, ph, TRUE); px += pw + dl_scale(6, d);
        MoveWindow(s->c_pill_skipped, px, py, pw + dl_scale(14, d), ph, TRUE);

        int fy = py + ph + dl_scale(8, d);
        MoveWindow(s->c_edit_filter, dl_scale(14, d), fy, dl_scale(260, d), dl_scale(26, d), TRUE);
        MoveWindow(s->c_btn_sel_safe, dl_scale(288, d), fy, dl_scale(84, d), dl_scale(26, d), TRUE);
        MoveWindow(s->c_btn_sel_none, dl_scale(378, d), fy, dl_scale(68, d), dl_scale(26, d), TRUE);

        split_top = fy + dl_scale(34, d);

        int btny = h - status_h + dl_scale(12, d);
        MoveWindow(s->c_btn_back_modes, dl_scale(14, d), btny, dl_scale(104, d), dl_scale(30, d), TRUE);
        MoveWindow(s->c_btn_move, w - dl_scale(168, d), btny, dl_scale(154, d), dl_scale(30, d), TRUE);
        MoveWindow(s->c_btn_preview, w - dl_scale(268, d), btny, dl_scale(92, d), dl_scale(30, d), TRUE);
    } else if (st3) {
        int qy = top_h + dl_scale(54, d);
        MoveWindow(s->c_combo_q_group, dl_scale(70, d), qy, dl_scale(130, d), dl_scale(140, d), TRUE);
        MoveWindow(s->c_combo_q_auto, dl_scale(310, d), qy, dl_scale(120, d), dl_scale(140, d), TRUE);
        split_top = qy + dl_scale(34, d);

        int btny = h - status_h + dl_scale(12, d);
        MoveWindow(s->c_btn_q_back, dl_scale(14, d), btny, dl_scale(96, d), dl_scale(30, d), TRUE);
        MoveWindow(s->c_btn_q_restore, dl_scale(122, d), btny, dl_scale(136, d), dl_scale(30, d), TRUE);
        MoveWindow(s->c_btn_q_empty, w - dl_scale(174, d), btny, dl_scale(160, d), dl_scale(30, d), TRUE);
        MoveWindow(s->c_btn_q_delete, w - dl_scale(362, d), btny, dl_scale(180, d), dl_scale(30, d), TRUE);
    }

    bool show_split = st2 || st3;
    show_ctrl(s->hwnd_list, show_split);
    if (show_split) {
        int ins_w = dl_scale(320, d);
        if (w < dl_scale(900, d)) ins_w = dl_scale(265, d);
        int list_w = w - ins_w;
        int split_h = h - status_h - split_top;
        if (split_h < 40) split_h = 40;
        MoveWindow(s->hwnd_list, 0, split_top, list_w, split_h, TRUE);
        SetRect(&s->rc_inspector, list_w, split_top, w, h - status_h);

        int iby = h - status_h - dl_scale(44, d);
        int ix = list_w + dl_scale(16, d);
        MoveWindow(s->c_btn_ins_open, ix, iby, dl_scale(120, d), dl_scale(28, d), TRUE);
        MoveWindow(s->c_btn_ins_cmd, ix + dl_scale(128, d), iby, dl_scale(124, d), dl_scale(28, d), TRUE);
        MoveWindow(s->c_btn_ins_recheck, ix + dl_scale(128, d), iby, dl_scale(96, d), dl_scale(28, d), TRUE);
    } else {
        show_ctrl(s->c_btn_ins_open, false);
        show_ctrl(s->c_btn_ins_cmd, false);
        show_ctrl(s->c_btn_ins_recheck, false);
    }

    update_dynamic_labels(s);
    rebuild_display_rows(s);
    InvalidateRect(s->hwnd, NULL, FALSE);
}

/* --- Drawing helpers --- */

static void draw_hline(HDC hdc, int x1, int x2, int y, COLORREF clr) {
    HPEN pen = CreatePen(PS_SOLID, 1, clr);
    HPEN old = (HPEN)SelectObject(hdc, pen);
    MoveToEx(hdc, x1, y, NULL);
    LineTo(hdc, x2, y);
    SelectObject(hdc, old);
    DeleteObject(pen);
}

static void draw_vline(HDC hdc, int x, int y1, int y2, COLORREF clr) {
    HPEN pen = CreatePen(PS_SOLID, 1, clr);
    HPEN old = (HPEN)SelectObject(hdc, pen);
    MoveToEx(hdc, x, y1, NULL);
    LineTo(hdc, x, y2);
    SelectObject(hdc, old);
    DeleteObject(pen);
}

static void draw_pill(HDC hdc, HFONT font, RECT r, const wchar_t *text,
                      COLORREF fg, COLORREF bg) {
    HBRUSH br = CreateSolidBrush(bg);
    HPEN pen = CreatePen(PS_SOLID, 1, bg);
    HBRUSH ob = (HBRUSH)SelectObject(hdc, br);
    HPEN op = (HPEN)SelectObject(hdc, pen);
    RoundRect(hdc, r.left, r.top, r.right, r.bottom, 6, 6);
    SelectObject(hdc, op);
    SelectObject(hdc, ob);
    DeleteObject(pen);
    DeleteObject(br);

    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, fg);
    HFONT of = (HFONT)SelectObject(hdc, font);
    DrawTextW(hdc, text, -1, &r, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    SelectObject(hdc, of);
}

static void paint_top_strip(AppState *s, HDC hdc) {
    FillRect(hdc, &s->rc_top, s->br_strip);
    draw_hline(hdc, s->rc_top.left, s->rc_top.right, s->rc_top.bottom - 1, DL_CLR_BORDER);

    UINT d = s->dpi;
    SetBkMode(hdc, TRANSPARENT);

    /* Subtle teal mark + DiskLight title */
    HBRUSH dot = CreateSolidBrush(DL_CLR_ACCENT);
    HBRUSH old_b = (HBRUSH)SelectObject(hdc, dot);
    HPEN np = (HPEN)SelectObject(hdc, GetStockObject(NULL_PEN));
    int dy = (s->rc_top.bottom - dl_scale(10, d)) / 2;
    Ellipse(hdc, dl_scale(14, d), dy, dl_scale(24, d), dy + dl_scale(10, d));
    SelectObject(hdc, np);
    SelectObject(hdc, old_b);
    DeleteObject(dot);

    HFONT of = (HFONT)SelectObject(hdc, s->font_bold);
    SetTextColor(hdc, DL_CLR_TEXT);
    RECT r_title = { dl_scale(30, d), 0, dl_scale(150, d), s->rc_top.bottom };
    DrawTextW(hdc, L"DiskLight", -1, &r_title, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    /* Drive bar with striped amber Quarantine segment */
    if (s->drive_count > 0 && s->active_drive < s->drive_count) {
        const DL_DriveInfo *drv = &s->drives[s->active_drive];
        RECT rb = s->rc_drive_bar;

        /* Border + free background */
        FillRect(hdc, &rb, s->br_white);
        if (drv->total_bytes > 0) {
            uint64_t used = (drv->total_bytes > drv->free_bytes) ? (drv->total_bytes - drv->free_bytes) : 0;
            uint64_t q = drv->quarantine_bytes;
            if (q > used) q = used;
            uint64_t normal_used = used - q;

            int inner_w = rb.right - rb.left - 2;
            int w_used = (int)((double)normal_used / (double)drv->total_bytes * (double)inner_w);
            int w_q = (int)((double)q / (double)drv->total_bytes * (double)inner_w);
            if (q > 0 && w_q < dl_scale(6, d)) w_q = dl_scale(6, d);

            RECT ru = { rb.left + 1, rb.top + 1, rb.left + 1 + w_used, rb.bottom - 1 };
            HBRUSH br_u = CreateSolidBrush(DL_CLR_ACCENT);
            FillRect(hdc, &ru, br_u);
            DeleteObject(br_u);

            if (w_q > 0) {
                int ql = ru.right;
                int qr = ql + w_q;
                if (qr > rb.right - 1) qr = rb.right - 1;
                RECT rq = { ql, rb.top + 1, qr, rb.bottom - 1 };
                SetBkColor(hdc, DL_CLR_AMBER_STRIPE_A);
                SetBkMode(hdc, OPAQUE);
                FillRect(hdc, &rq, s->br_amber_hatch);
                SetBkMode(hdc, TRANSPARENT);
            }
        }
        HBRUSH br_b = CreateSolidBrush(DL_CLR_BORDER);
        FrameRect(hdc, &rb, br_b);
        DeleteObject(br_b);

        /* Drive caption directly above/beside bar */
        wchar_t free_s[32], q_s[32], cap[128];
        dl_format_bytes(drv->free_bytes, free_s, 32);
        if (drv->quarantine_bytes > 0) {
            dl_format_bytes(drv->quarantine_bytes, q_s, 32);
            swprintf(cap, 128, L"%lc:  %ls free  (%ls in Quarantine)%ls",
                     drv->root[0], free_s, q_s,
                     s->drive_count > 1 ? L"  \x25BE" : L"");
        } else {
            swprintf(cap, 128, L"%lc:  %ls free%ls",
                     drv->root[0], free_s,
                     s->drive_count > 1 ? L"  \x25BE" : L"");
        }
        SelectObject(hdc, s->font_small);
        SetTextColor(hdc, DL_CLR_TEXT_MUTED);
        RECT rc_cap = { rb.left, rb.top - dl_scale(14, d), rb.right, rb.top };
        DrawTextW(hdc, cap, -1, &rc_cap, DT_LEFT | DT_BOTTOM | DT_SINGLELINE);
    }

    SelectObject(hdc, of);
}

static void paint_launch_stage(AppState *s, HDC hdc, int w, int h) {
    UINT d = s->dpi;
    int lx = dl_scale(48, d);
    int y = s->rc_top.bottom + dl_scale(14, d);
    SetBkMode(hdc, TRANSPARENT);

    if (s->q_total_bytes > 0) {
        RECT rb = { lx - dl_scale(10, d), y, w - dl_scale(28, d), y + dl_scale(36, d) };
        FillRect(hdc, &rb, s->br_amber_bg);
        HBRUSH bdr = CreateSolidBrush(RGB(232, 200, 140));
        FrameRect(hdc, &rb, bdr);
        DeleteObject(bdr);

        bool big = false;
        if (s->active_drive < s->drive_count) {
            big = dl_quarantine_is_getting_big(s->q_total_bytes,
                                               s->drives[s->active_drive].free_bytes,
                                               (uint64_t)s->cfg.warn_quarantine_gb * 1024ULL * 1024ULL * 1024ULL,
                                               DL_DEFAULT_LOW_FREE_WARN_BYTES);
        }
        wchar_t qb[32], msg[200];
        dl_format_bytes(s->q_total_bytes, qb, 32);
        swprintf(msg, 200, big
                 ? L"Quarantine is getting big: %ls waiting on disk (frees 0 GB until emptied)"
                 : L"Quarantine holds %ls from earlier (frees 0 GB until emptied)", qb);

        /* Crisp amber circle badge with '!' */
        int bsz = dl_scale(18, d);
        int bx  = rb.left + dl_scale(10, d);
        int by2 = rb.top + ((rb.bottom - rb.top) - bsz) / 2;
        HBRUSH ab = CreateSolidBrush(DL_CLR_WARN_FG);
        HPEN ap = (HPEN)SelectObject(hdc, GetStockObject(NULL_PEN));
        HBRUSH oa = (HBRUSH)SelectObject(hdc, ab);
        Ellipse(hdc, bx, by2, bx + bsz, by2 + bsz);
        SelectObject(hdc, oa);
        SelectObject(hdc, ap);
        DeleteObject(ab);
        HFONT of = (HFONT)SelectObject(hdc, s->font_small);
        SetTextColor(hdc, RGB(255, 255, 255));
        RECT rbang = { bx, by2, bx + bsz, by2 + bsz };
        DrawTextW(hdc, L"!", -1, &rbang, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

        SelectObject(hdc, s->font_bold);
        SetTextColor(hdc, DL_CLR_WARN_FG);
        RECT rt = { bx + bsz + dl_scale(10, d), rb.top, rb.right - dl_scale(160, d), rb.bottom };
        DrawTextW(hdc, msg, -1, &rt, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        SelectObject(hdc, of);
        y += dl_scale(44, d);
    }

    if (s->running_mask != DL_APP_NONE) {
        RECT rb = { lx - dl_scale(10, d), y, w - dl_scale(28, d), y + dl_scale(36, d) };
        HBRUSH sbg = CreateSolidBrush(DL_CLR_INFO_BG);
        FillRect(hdc, &rb, sbg);
        DeleteObject(sbg);
        HBRUSH bdr = CreateSolidBrush(DL_CLR_BORDER);
        FrameRect(hdc, &rb, bdr);
        DeleteObject(bdr);

        /* Crisp slate circle badge with 'i' */
        int bsz = dl_scale(18, d);
        int bx  = rb.left + dl_scale(10, d);
        int by2 = rb.top + ((rb.bottom - rb.top) - bsz) / 2;
        HBRUSH ib = CreateSolidBrush(DL_CLR_INFO_FG);
        HPEN ip = (HPEN)SelectObject(hdc, GetStockObject(NULL_PEN));
        HBRUSH oi = (HBRUSH)SelectObject(hdc, ib);
        Ellipse(hdc, bx, by2, bx + bsz, by2 + bsz);
        SelectObject(hdc, oi);
        SelectObject(hdc, ip);
        DeleteObject(ib);
        HFONT of = (HFONT)SelectObject(hdc, s->font_small);
        SetTextColor(hdc, RGB(255, 255, 255));
        RECT ri = { bx, by2, bx + bsz, by2 + bsz };
        DrawTextW(hdc, L"i", -1, &ri, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

        wchar_t apps[200], msg[320];
        dl_format_running_apps(s->running_mask, apps, 200);
        swprintf(msg, 320, s->recheck_still_running
                 ? L"Still running: %ls  \x2014  close background/tray apps to unlock more space"
                 : L"Running: %ls  \x2014  close to unlock more space", apps);
        SelectObject(hdc, s->font_ui);
        SetTextColor(hdc, DL_CLR_INFO_FG);
        RECT rt = { bx + bsz + dl_scale(10, d), rb.top, rb.right - dl_scale(120, d), rb.bottom };
        DrawTextW(hdc, msg, -1, &rt, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        SelectObject(hdc, of);
        y += dl_scale(44, d);
    }

    HFONT of = (HFONT)SelectObject(hdc, s->font_title);
    SetTextColor(hdc, DL_CLR_TEXT);
    RECT rh = { lx, y + dl_scale(14, d), w - lx, y + dl_scale(48, d) };
    DrawTextW(hdc, L"How deep should DiskLight look?", -1, &rh, DT_LEFT | DT_TOP | DT_SINGLELINE);

    if (s->is_scanning && s->progress_text[0] != L'\0') {
        SelectObject(hdc, s->font_small);
        SetTextColor(hdc, DL_CLR_TEXT_MUTED);
        int py = s->progress_text_y;
        RECT rp = { lx, py, w - lx, py + dl_scale(22, d) };
        DrawTextW(hdc, s->progress_text, -1, &rp, DT_LEFT | DT_TOP | DT_SINGLELINE | DT_PATH_ELLIPSIS);
    }

    SelectObject(hdc, s->font_small);
    SetTextColor(hdc, DL_CLR_TEXT_MUTED);
    RECT rf = { lx, h - dl_scale(38, d), w - lx, h - dl_scale(14, d) };
    const wchar_t *foot = s->cfg.storage_readonly_warning
        ? L"Note: Portable folder was read-only; using %LOCALAPPDATA%\\DiskLight  \x00B7  Offline  \x00B7  Reversible"
        : L"Offline  \x00B7  Your account only  \x00B7  OneDrive, USB drives skipped  \x00B7  Reversible";
    DrawTextW(hdc, foot, -1, &rf, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    SelectObject(hdc, of);
}

static void paint_inspector(AppState *s, HDC hdc) {
    RECT r = s->rc_inspector;
    FillRect(hdc, &r, s->br_white);
    draw_vline(hdc, r.left, r.top, r.bottom, DL_CLR_BORDER);

    UINT d = s->dpi;
    int px = r.left + dl_scale(16, d);
    int pr = r.right - dl_scale(16, d);
    int y  = r.top + dl_scale(16, d);
    SetBkMode(hdc, TRANSPARENT);
    HFONT of = (HFONT)SelectObject(hdc, s->font_bold);

    if (s->selected_row < 0 || s->selected_row >= (int)s->rows_len) {
        SetTextColor(hdc, DL_CLR_TEXT_MUTED);
        SelectObject(hdc, s->font_ui);
        RECT re = { px, y, pr, y + dl_scale(40, d) };
        DrawTextW(hdc, L"Select an item to see details.", -1, &re, DT_LEFT | DT_TOP | DT_WORDBREAK);
        SelectObject(hdc, of);
        return;
    }

    const DisplayRow *row = &s->rows[s->selected_row];
    if (row->is_more_notice) {
        wchar_t mc[32], msg_m[200];
        dl_format_count(row->more_count, mc, 32);
        swprintf(msg_m, 200,
                 L"%ls more file(s) are included in the total and selection, but hidden from the list to keep scrolling fast.\n\nUse Open in Explorer to inspect every file.",
                 mc);
        SetTextColor(hdc, DL_CLR_TEXT_MUTED);
        SelectObject(hdc, s->font_ui);
        RECT rm = { px, y, pr, y + dl_scale(110, d) };
        DrawTextW(hdc, msg_m, -1, &rm, DT_LEFT | DT_TOP | DT_WORDBREAK);
        SelectObject(hdc, of);
        return;
    }
    if (!row->is_quarantine) {
        const DL_ScanGroup *g = &s->scan.groups[row->group_idx];

        /* Title */
        SetTextColor(hdc, DL_CLR_TEXT);
        RECT rt = { px, y, pr, y + dl_scale(28, d) };
        DrawTextW(hdc, g->title ? g->title : L"", -1, &rt, DT_LEFT | DT_TOP | DT_SINGLELINE | DT_END_ELLIPSIS);
        y += dl_scale(28, d);

        /* Badge + summary line */
        const wchar_t *badge = (g->risk == DL_RISK_SAFE) ? L"Safe" :
                               (g->risk == DL_RISK_CHECK) ? L"Check first" :
                               (g->risk == DL_RISK_INFO) ? L"Info (read-only)" : L"In use";
        COLORREF bfg = (g->risk == DL_RISK_SAFE) ? DL_CLR_SAFE_FG :
                       (g->risk == DL_RISK_CHECK) ? DL_CLR_WARN_FG : DL_CLR_INFO_FG;
        COLORREF bbg = (g->risk == DL_RISK_SAFE) ? DL_CLR_SAFE_BG :
                       (g->risk == DL_RISK_CHECK) ? DL_CLR_WARN_BG : DL_CLR_INFO_BG;
        RECT rpill = { px, y, px + dl_scale(96, d), y + dl_scale(20, d) };
        draw_pill(hdc, s->font_small, rpill, badge, bfg, bbg);

        wchar_t cnt[32], sz[32], sub[128];
        dl_format_count(g->file_count, cnt, 32);
        dl_format_bytes(g->disk_bytes, sz, 32);
        if (g->is_info_only && g->disk_bytes == 0) {
            swprintf(sub, 128, L"System managed");
        } else {
            swprintf(sub, 128, L"%ls  \x00B7  %ls files", sz, cnt);
        }
        SelectObject(hdc, s->font_small);
        SetTextColor(hdc, DL_CLR_TEXT_MUTED);
        RECT rsub = { rpill.right + dl_scale(10, d), y, pr, y + dl_scale(20, d) };
        DrawTextW(hdc, sub, -1, &rsub, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        y += dl_scale(30, d);

        /* Plain-English description */
        SelectObject(hdc, s->font_ui);
        SetTextColor(hdc, DL_CLR_TEXT);
        RECT rdesc = { px, y, pr, y + dl_scale(82, d) };
        DrawTextW(hdc, g->plain_desc ? g->plain_desc : L"", -1, &rdesc, DT_LEFT | DT_TOP | DT_WORDBREAK);
        y += dl_scale(86, d);

        if (g->skipped_count > 0) {
            wchar_t sk_cnt[32], sk_msg[128];
            dl_format_count(g->skipped_count, sk_cnt, 32);
            swprintf(sk_msg, 128, L"Skipped: %ls item(s) (locked, cloud, or reparse)", sk_cnt);
            SelectObject(hdc, s->font_small);
            SetTextColor(hdc, DL_CLR_WARN_FG);
            RECT rsk = { px, y, pr, y + dl_scale(20, d) };
            DrawTextW(hdc, sk_msg, -1, &rsk, DT_LEFT | DT_TOP | DT_SINGLELINE | DT_END_ELLIPSIS);
            y += dl_scale(22, d);
        }

        if (g->copy_command && g->copy_command[0] != L'\0') {
            SelectObject(hdc, s->font_small);
            SetTextColor(hdc, DL_CLR_TEXT_MUTED);
            RECT rch = { px, y, pr, y + dl_scale(18, d) };
            DrawTextW(hdc, L"Suggested Windows command:", -1, &rch, DT_LEFT | DT_TOP | DT_SINGLELINE);
            y += dl_scale(18, d);
            RECT rcb = { px, y, pr, y + dl_scale(34, d) };
            HBRUSH bgc = CreateSolidBrush(DL_CLR_BG_STRIP);
            FillRect(hdc, &rcb, bgc);
            DeleteObject(bgc);
            HBRUSH bdc = CreateSolidBrush(DL_CLR_BORDER);
            FrameRect(hdc, &rcb, bdc);
            DeleteObject(bdc);
            SetTextColor(hdc, DL_CLR_TEXT);
            RECT rct = { rcb.left + dl_scale(8, d), rcb.top, rcb.right - dl_scale(8, d), rcb.bottom };
            DrawTextW(hdc, g->copy_command, -1, &rct, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            y += dl_scale(44, d);
        } else if (g->files_len > 0) {
            SelectObject(hdc, s->font_bold);
            SetTextColor(hdc, DL_CLR_TEXT_MUTED);
            RECT rlh = { px, y, pr, y + dl_scale(20, d) };
            DrawTextW(hdc, L"Largest files:", -1, &rlh, DT_LEFT | DT_TOP | DT_SINGLELINE);
            y += dl_scale(22, d);

            SelectObject(hdc, s->font_small);
            size_t show = g->files_len < 5 ? g->files_len : 5;
            for (size_t i = 0; i < show && y + dl_scale(20, d) < r.bottom - dl_scale(54, d); i++) {
                const wchar_t *p = g->files[i].path;
                const wchar_t *base = wcsrchr(p, L'\\');
                base = base ? base + 1 : p;
                wchar_t fs[32];
                dl_format_bytes(g->files[i].disk_bytes, fs, 32);

                SetTextColor(hdc, DL_CLR_TEXT);
                RECT rn = { px, y, pr - dl_scale(66, d), y + dl_scale(18, d) };
                DrawTextW(hdc, base, -1, &rn, DT_LEFT | DT_TOP | DT_SINGLELINE | DT_END_ELLIPSIS);
                SetTextColor(hdc, DL_CLR_TEXT_MUTED);
                RECT rs = { pr - dl_scale(64, d), y, pr, y + dl_scale(18, d) };
                DrawTextW(hdc, fs, -1, &rs, DT_RIGHT | DT_TOP | DT_SINGLELINE);
                y += dl_scale(20, d);
            }
        }
    } else {
        /* Stage 3 Quarantine inspector (group summary when group row selected!) */
        const QGroupView *gv = &s->q_groups[row->group_idx];
        if (row->is_group) {
            SetTextColor(hdc, DL_CLR_TEXT);
            RECT rt = { px, y, pr, y + dl_scale(28, d) };
            DrawTextW(hdc, gv->title, -1, &rt, DT_LEFT | DT_TOP | DT_SINGLELINE | DT_END_ELLIPSIS);
            y += dl_scale(28, d);

            wchar_t cnt[32], sz[32], sub[128];
            dl_format_count(gv->len, cnt, 32);
            dl_format_bytes(gv->total_bytes, sz, 32);
            swprintf(sub, 128, L"%ls  \x00B7  %ls file(s)", sz, cnt);
            RECT rpill = { px, y, px + dl_scale(88, d), y + dl_scale(20, d) };
            draw_pill(hdc, s->font_small, rpill, L"Quarantine", DL_CLR_WARN_FG, DL_CLR_WARN_BG);
            SelectObject(hdc, s->font_small);
            SetTextColor(hdc, DL_CLR_TEXT_MUTED);
            RECT rsub = { rpill.right + dl_scale(10, d), y, pr, y + dl_scale(20, d) };
            DrawTextW(hdc, sub, -1, &rsub, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            y += dl_scale(32, d);

            if (gv->len > 0) {
                const DL_QEntry *first = &s->qlist.items[gv->item_indices[0]];
                SelectObject(hdc, s->font_small);
                SetTextColor(hdc, DL_CLR_TEXT_MUTED);
                RECT rr = { px, y, pr, y + dl_scale(44, d) };
                wchar_t loc[512];
                swprintf(loc, 512, L"Stored in:\n%ls", first->root_dir ? first->root_dir : L"");
                DrawTextW(hdc, loc, -1, &rr, DT_LEFT | DT_TOP | DT_WORDBREAK);
                y += dl_scale(52, d);
            }

            SelectObject(hdc, s->font_ui);
            SetTextColor(hdc, DL_CLR_TEXT_MUTED);
            RECT rn = { px, y, pr, y + dl_scale(70, d) };
            DrawTextW(hdc, L"Files stay plain, unencrypted, and browsable on disk until permanently deleted here.",
                      -1, &rn, DT_LEFT | DT_TOP | DT_WORDBREAK);
        } else {
            const DL_QEntry *e = &s->qlist.items[row->file_idx];

            SetTextColor(hdc, DL_CLR_TEXT);
            RECT rt = { px, y, pr, y + dl_scale(28, d) };
            DrawTextW(hdc, wcsrchr(e->original_path, L'\\') ? wcsrchr(e->original_path, L'\\') + 1 : e->original_path,
                      -1, &rt, DT_LEFT | DT_TOP | DT_SINGLELINE | DT_END_ELLIPSIS);
            y += dl_scale(30, d);

            FILETIME now_ft;
            GetSystemTimeAsFileTime(&now_ft);
            uint64_t ticks = (e->moved_unix_sec + 11644473600ULL) * 10000000ULL;
            FILETIME mft = { (DWORD)(ticks & 0xFFFFFFFFULL), (DWORD)(ticks >> 32) };
            wchar_t dt[64], line[160];
            dl_format_filetime_friendly(mft, now_ft, dt, 64);
            const wchar_t *mname = (e->mode == DL_MODE_LIGHT) ? L"Light" :
                                   (e->mode == DL_MODE_DEEP) ? L"Deep" : L"Custom";
            swprintf(line, 160, L"Moved: %ls (%ls)", dt, mname);
            SelectObject(hdc, s->font_small);
            SetTextColor(hdc, DL_CLR_TEXT_MUTED);
            RECT rd = { px, y, pr, y + dl_scale(20, d) };
            DrawTextW(hdc, line, -1, &rd, DT_LEFT | DT_TOP | DT_SINGLELINE);
            y += dl_scale(24, d);

            RECT rf = { px, y, pr, y + dl_scale(60, d) };
            SetTextColor(hdc, DL_CLR_TEXT);
            DrawTextW(hdc, e->original_path ? e->original_path : L"", -1, &rf, DT_LEFT | DT_TOP | DT_WORDBREAK);
            y += dl_scale(68, d);

            SelectObject(hdc, s->font_ui);
            SetTextColor(hdc, DL_CLR_TEXT_MUTED);
            RECT rn = { px, y, pr, y + dl_scale(70, d) };
            DrawTextW(hdc, L"Files stay plain, unencrypted, and browsable on disk until permanently deleted here.",
                      -1, &rn, DT_LEFT | DT_TOP | DT_WORDBREAK);
        }
    }

    SelectObject(hdc, of);
}

static void paint_status_bar(AppState *s, HDC hdc) {
    RECT r = s->rc_status_bar;
    FillRect(hdc, &r, s->br_strip);
    draw_hline(hdc, r.left, r.right, r.top, DL_CLR_BORDER);

    if (s->stage == STAGE_REVIEW) {
        uint64_t sb = 0, sf = 0;
        calc_review_selection(s, &sb, &sf);
        wchar_t sz[32], cnt[32], msg[160];
        dl_format_bytes(sb, sz, 32);
        dl_format_count(sf, cnt, 32);
        swprintf(msg, 160, s->cfg.use_recycle_bin
                 ? L"Selected: %ls (%ls files)  \x00B7  Sends to Windows Recycle Bin"
                 : L"Selected: %ls (%ls files)  \x00B7  Moves to Quarantine first (0 GB freed until emptied)",
                 sz, cnt);
        HFONT of = (HFONT)SelectObject(hdc, s->font_small);
        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, DL_CLR_TEXT_MUTED);
        RECT rt = { dl_scale(132, s->dpi), r.top, r.right - dl_scale(280, s->dpi), r.bottom };
        DrawTextW(hdc, msg, -1, &rt, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        SelectObject(hdc, of);
    }
}

static void paint_quarantine_header(AppState *s, HDC hdc, int w) {
    UINT d = s->dpi;
    RECT rh = { 0, s->rc_top.bottom, w, s->rc_top.bottom + dl_scale(88, d) };
    FillRect(hdc, &rh, s->br_white);
    draw_hline(hdc, 0, w, rh.bottom - 1, DL_CLR_BORDER);

    SetBkMode(hdc, TRANSPARENT);
    wchar_t qb[32], cnt[32], line1[160];
    dl_format_bytes(s->q_total_bytes, qb, 32);
    dl_format_count(s->qlist.len, cnt, 32);
    if (s->qlist.len == 0) {
        swprintf(line1, 160, L"Quarantine is empty.");
    } else {
        swprintf(line1, 160, L"Waiting in Quarantine: %ls (%ls files)", qb, cnt);
    }
    HFONT of = (HFONT)SelectObject(hdc, s->font_bold);
    SetTextColor(hdc, DL_CLR_TEXT);
    RECT r1 = { dl_scale(16, d), rh.top + dl_scale(10, d), w - dl_scale(16, d), rh.top + dl_scale(32, d) };
    DrawTextW(hdc, line1, -1, &r1, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    if (s->qlist.len > 0 && s->active_drive < s->drive_count) {
        uint64_t cur_free = s->drives[s->active_drive].free_bytes;
        uint64_t after_free = cur_free + s->drives[s->active_drive].quarantine_bytes;
        wchar_t f1[32], f2[32], line2[160];
        dl_format_bytes(cur_free, f1, 32);
        dl_format_bytes(after_free, f2, 32);
        swprintf(line2, 160, L"Emptying frees: %ls  \x2192  %ls on %lc:",
                 f1, f2, s->drives[s->active_drive].root[0]);
        SelectObject(hdc, s->font_ui);
        SetTextColor(hdc, DL_CLR_SAFE_FG);
        RECT r2 = { dl_scale(16, d), rh.top + dl_scale(32, d), w - dl_scale(16, d), rh.top + dl_scale(52, d) };
        DrawTextW(hdc, line2, -1, &r2, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    }

    SelectObject(hdc, s->font_small);
    SetTextColor(hdc, DL_CLR_TEXT_MUTED);
    RECT rg = { dl_scale(16, d), rh.top + dl_scale(56, d), dl_scale(66, d), rh.top + dl_scale(78, d) };
    DrawTextW(hdc, L"Group:", -1, &rg, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    RECT ra = { dl_scale(220, d), rh.top + dl_scale(56, d), dl_scale(306, d), rh.top + dl_scale(78, d) };
    DrawTextW(hdc, L"Auto-delete:", -1, &ra, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    SelectObject(hdc, of);
}

/* --- Custom double-buffered list pane --- */

static void draw_checkbox(HDC hdc, int x, int y, int sz, int state) {
    RECT r = { x, y, x + sz, y + sz };
    HBRUSH fill = (state == 0) ? g_app->br_white : g_app->br_accent;
    FillRect(hdc, &r, fill);
    HPEN pen = CreatePen(PS_SOLID, 1, (state == 0) ? RGB(150, 160, 172) : DL_CLR_ACCENT);
    HPEN op = (HPEN)SelectObject(hdc, pen);
    HBRUSH nb = (HBRUSH)SelectObject(hdc, GetStockObject(NULL_BRUSH));
    Rectangle(hdc, r.left, r.top, r.right, r.bottom);
    SelectObject(hdc, nb);
    SelectObject(hdc, op);
    DeleteObject(pen);

    if (state == 2) {
        HPEN wp = CreatePen(PS_SOLID, 2, RGB(255, 255, 255));
        op = (HPEN)SelectObject(hdc, wp);
        MoveToEx(hdc, x + 3, y + sz / 2, NULL);
        LineTo(hdc, x + sz / 2 - 1, y + sz - 4);
        LineTo(hdc, x + sz - 3, y + 4);
        SelectObject(hdc, op);
        DeleteObject(wp);
    } else if (state == 1) {
        HPEN wp = CreatePen(PS_SOLID, 2, RGB(255, 255, 255));
        op = (HPEN)SelectObject(hdc, wp);
        MoveToEx(hdc, x + 3, y + sz / 2, NULL);
        LineTo(hdc, x + sz - 3, y + sz / 2);
        SelectObject(hdc, op);
        DeleteObject(wp);
    }
}

static void toggle_row_check(AppState *s, size_t ridx) {
    if (ridx >= s->rows_len) return;
    const DisplayRow *r = &s->rows[ridx];
    if (r->is_more_notice) return;
    if (!r->is_quarantine) {
        const DL_ScanGroup *g = &s->scan.groups[r->group_idx];
        if (g->is_info_only || g->risk == DL_RISK_IN_USE || !s->file_checked || !s->file_checked[r->group_idx]) {
            return;
        }
        if (r->is_group) {
            if (g->category == DL_CAT_DUPLICATES) {
                /* HARD RULE: never allow selecting every copy in a duplicate group!
                 * Checking a group selects copies 1..N-1 (leaves copy 0 kept). */
                size_t cur_chk = 0;
                for (size_t j = 0; j < g->files_len; j++) if (s->file_checked[r->group_idx][j]) cur_chk++;
                if (cur_chk == 0 && g->files_len >= 2) {
                    s->file_checked[r->group_idx][0] = false;
                    for (size_t j = 1; j < g->files_len; j++) s->file_checked[r->group_idx][j] = true;
                } else {
                    for (size_t j = 0; j < g->files_len; j++) s->file_checked[r->group_idx][j] = false;
                }
            } else {
                bool target = (get_group_check_state(s, r->group_idx) != 2);
                for (size_t j = 0; j < g->files_len; j++) s->file_checked[r->group_idx][j] = target;
            }
        } else {
            bool want = !s->file_checked[r->group_idx][r->file_idx];
            if (want && g->category == DL_CAT_DUPLICATES) {
                size_t cur_chk = 0;
                for (size_t j = 0; j < g->files_len; j++) if (s->file_checked[r->group_idx][j]) cur_chk++;
                if (cur_chk + 1 >= g->files_len) {
                    MessageBoxW(s->hwnd,
                                L"At least 1 copy in each duplicate group must stay kept.\nUncheck another copy first if you want to move this one.",
                                L"DiskLight \x2014 Safety Rule", MB_OK | MB_ICONINFORMATION);
                    return;
                }
            }
            s->file_checked[r->group_idx][r->file_idx] = want;
        }
    } else if (s->q_checked) {
        if (r->is_group) {
            const QGroupView *gv = &s->q_groups[r->group_idx];
            bool target = (get_qgroup_check_state(s, r->group_idx) != 2);
            for (size_t k = 0; k < gv->len; k++) s->q_checked[gv->item_indices[k]] = target;
        } else {
            s->q_checked[r->file_idx] = !s->q_checked[r->file_idx];
        }
    }
    update_dynamic_labels(s);
    InvalidateRect(s->hwnd_list, NULL, FALSE);
    InvalidateRect(s->hwnd, &s->rc_status_bar, FALSE);
}

static void toggle_row_expand(AppState *s, size_t ridx) {
    if (ridx >= s->rows_len) return;
    const DisplayRow *r = &s->rows[ridx];
    if (!r->is_group) return;
    if (!r->is_quarantine) {
        if (s->grp_expanded && s->scan.groups[r->group_idx].files_len > 0) {
            s->grp_expanded[r->group_idx] = !s->grp_expanded[r->group_idx];
        }
    } else {
        s->q_groups[r->group_idx].expanded = !s->q_groups[r->group_idx].expanded;
    }
    rebuild_display_rows(s);
}

static void ensure_row_visible(AppState *s, int ridx) {
    if (ridx < 0 || !s->hwnd_list) return;
    RECT rc;
    GetClientRect(s->hwnd_list, &rc);
    int page_h = rc.bottom - rc.top;
    int top = ridx * s->row_height;
    int bot = top + s->row_height;
    if (top < s->scroll_y) s->scroll_y = top;
    else if (bot > s->scroll_y + page_h) s->scroll_y = bot - page_h;
    if (s->scroll_y < 0) s->scroll_y = 0;
    rebuild_display_rows(s);
}

static void show_context_menu(AppState *s, POINT pt_screen) {
    if (s->selected_row < 0 || s->selected_row >= (int)s->rows_len) return;
    const DisplayRow *r = &s->rows[s->selected_row];
    if (r->is_more_notice) return;

    HMENU menu = CreatePopupMenu();
    AppendMenuW(menu, MF_STRING, IDM_CTX_OPEN, L"Open in Explorer");
    AppendMenuW(menu, MF_STRING, IDM_CTX_COPY_PATH, L"Copy path");
    if (!r->is_quarantine) {
        const DL_ScanGroup *g = &s->scan.groups[r->group_idx];
        if (g->copy_command && g->copy_command[0]) {
            AppendMenuW(menu, MF_STRING, IDM_CTX_COPY_CMD, L"Copy command");
        }
        if (!g->is_info_only) {
            AppendMenuW(menu, MF_SEPARATOR, 0, NULL);
            AppendMenuW(menu, MF_STRING, IDM_CTX_EXCLUDE, L"Exclude this folder forever");
        }
    } else {
        AppendMenuW(menu, MF_SEPARATOR, 0, NULL);
        AppendMenuW(menu, MF_STRING, IDM_CTX_RESTORE, L"Restore");
    }
    TrackPopupMenu(menu, TPM_RIGHTBUTTON, pt_screen.x, pt_screen.y, 0, s->hwnd, NULL);
    DestroyMenu(menu);
}

static LRESULT CALLBACK list_wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    AppState *s = g_app;
    if (!s) return DefWindowProcW(hwnd, msg, wp, lp);

    switch (msg) {
    case WM_ERASEBKGND:
        return 1;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hwnd, &ps);
        RECT rc;
        GetClientRect(hwnd, &rc);
        int w = rc.right - rc.left;
        int h = rc.bottom - rc.top;

        HDC mem = CreateCompatibleDC(hdc);
        HBITMAP bmp = CreateCompatibleBitmap(hdc, w, h);
        HBITMAP obmp = (HBITMAP)SelectObject(mem, bmp);
        FillRect(mem, &rc, s->br_white);

        UINT d = s->dpi;
        int rh = s->row_height;
        int chk_sz = dl_scale(14, d);
        SetBkMode(mem, TRANSPARENT);

        if (s->rows_len == 0) {
            HFONT of = (HFONT)SelectObject(mem, s->font_ui);
            SetTextColor(mem, DL_CLR_TEXT_MUTED);
            wchar_t empty_buf[200];
            const wchar_t *empty = L"No matching items for this filter.";
            if (s->stage == STAGE_QUARANTINE) {
                empty = L"Nothing waiting in Quarantine.";
            } else if (s->filter_text[0] != L'\0') {
                swprintf(empty_buf, 200, L"No matches for \"%ls\".", s->filter_text);
                empty = empty_buf;
            }
            DrawTextW(mem, empty, -1, &rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            SelectObject(mem, of);
        } else {
            int first = s->scroll_y / rh;
            int last  = (s->scroll_y + h) / rh + 1;
            if (last > (int)s->rows_len) last = (int)s->rows_len;

            for (int i = first; i < last; i++) {
                const DisplayRow *r = &s->rows[i];
                int y = i * rh - s->scroll_y;
                RECT rr = { 0, y, w, y + rh };

                if (i == s->selected_row) {
                    HBRUSH sb = CreateSolidBrush(DL_CLR_BG_SELECT);
                    FillRect(mem, &rr, sb);
                    DeleteObject(sb);
                } else if (i == s->hover_row) {
                    HBRUSH hb = CreateSolidBrush(DL_CLR_BG_SUBTLE);
                    FillRect(mem, &rr, hb);
                    DeleteObject(hb);
                }
                draw_hline(mem, 0, w, y + rh - 1, RGB(238, 241, 245));

                if (r->is_more_notice) {
                    wchar_t mc[32], more_txt[160];
                    dl_format_count(r->more_count, mc, 32);
                    swprintf(more_txt, 160,
                             L"\x2026 and %ls more file(s) (showing top 250 \x2014 Open in Explorer to view all)",
                             mc);
                    HFONT of = (HFONT)SelectObject(mem, s->font_small);
                    SetTextColor(mem, DL_CLR_TEXT_MUTED);
                    RECT rm = { dl_scale(62, d), y, w - dl_scale(12, d), y + rh };
                    DrawTextW(mem, more_txt, -1, &rm, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                    SelectObject(mem, of);
                    continue;
                }

                int indent = r->is_group ? dl_scale(10, d) : dl_scale(38, d);
                int x = indent;

                /* Expand chevron for group rows */
                if (r->is_group) {
                    bool can_exp = r->is_quarantine
                        ? (s->q_groups[r->group_idx].len > 0)
                        : (s->scan.groups[r->group_idx].files_len > 0);
                    bool exp = r->is_quarantine
                        ? s->q_groups[r->group_idx].expanded
                        : (s->grp_expanded && s->grp_expanded[r->group_idx]);
                    if (can_exp) {
                        HFONT of = (HFONT)SelectObject(mem, s->font_small);
                        SetTextColor(mem, DL_CLR_TEXT_MUTED);
                        RECT rchev = { x, y, x + dl_scale(14, d), y + rh };
                        DrawTextW(mem, exp ? L"\x25BE" : L"\x25B8", -1, &rchev,
                                  DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                        SelectObject(mem, of);
                    }
                    x += dl_scale(18, d);
                }

                /* Checkbox (suppressed on Info & In-use rows!) */
                bool has_chk = true;
                int cstate = 0;
                if (!r->is_quarantine) {
                    const DL_ScanGroup *g = &s->scan.groups[r->group_idx];
                    if (g->is_info_only || g->risk == DL_RISK_IN_USE) {
                        has_chk = false;
                    } else if (r->is_group) {
                        cstate = get_group_check_state(s, r->group_idx);
                    } else {
                        cstate = (s->file_checked && s->file_checked[r->group_idx] &&
                                  s->file_checked[r->group_idx][r->file_idx]) ? 2 : 0;
                    }
                } else {
                    if (r->is_group) {
                        cstate = get_qgroup_check_state(s, r->group_idx);
                    } else {
                        cstate = (s->q_checked && s->q_checked[r->file_idx]) ? 2 : 0;
                    }
                }

                if (has_chk) {
                    draw_checkbox(mem, x, y + (rh - chk_sz) / 2, chk_sz, cstate);
                }
                x += chk_sz + dl_scale(10, d);

                /* Right-aligned size + optional semantic badge */
                int size_w = dl_scale(76, d);
                int pill_w = (!r->is_quarantine && r->is_group) ? dl_scale(62, d) : 0;
                int text_right = w - dl_scale(12, d) - size_w - (pill_w ? pill_w + dl_scale(10, d) : 0);

                const wchar_t *label = L"";
                wchar_t sz_buf[32] = L"";

                if (!r->is_quarantine) {
                    const DL_ScanGroup *g = &s->scan.groups[r->group_idx];
                    if (r->is_group) {
                        label = g->title ? g->title : L"";
                        if (g->is_info_only && g->disk_bytes == 0) {
                            dl_wcs_copy(sz_buf, 32, L"System");
                        } else {
                            dl_format_bytes(g->disk_bytes, sz_buf, 32);
                        }
                        const wchar_t *ptxt = (g->risk == DL_RISK_SAFE) ? L"Safe" :
                                              (g->risk == DL_RISK_CHECK) ? L"Check" :
                                              (g->risk == DL_RISK_INFO) ? L"Info" : L"In use";
                        COLORREF pfg = (g->risk == DL_RISK_SAFE) ? DL_CLR_SAFE_FG :
                                       (g->risk == DL_RISK_CHECK) ? DL_CLR_WARN_FG : DL_CLR_INFO_FG;
                        COLORREF pbg = (g->risk == DL_RISK_SAFE) ? DL_CLR_SAFE_BG :
                                       (g->risk == DL_RISK_CHECK) ? DL_CLR_WARN_BG : DL_CLR_INFO_BG;
                        RECT rp = { text_right + dl_scale(6, d), y + (rh - dl_scale(18, d)) / 2,
                                    text_right + dl_scale(6, d) + pill_w, y + (rh + dl_scale(18, d)) / 2 };
                        draw_pill(mem, s->font_small, rp, ptxt, pfg, pbg);
                    } else {
                        const wchar_t *fp = g->files[r->file_idx].path;
                        label = wcsrchr(fp, L'\\') ? wcsrchr(fp, L'\\') + 1 : fp;
                        dl_format_bytes(g->files[r->file_idx].disk_bytes, sz_buf, 32);
                    }
                } else {
                    if (r->is_group) {
                        label = s->q_groups[r->group_idx].title;
                        dl_format_bytes(s->q_groups[r->group_idx].total_bytes, sz_buf, 32);
                    } else {
                        const DL_QEntry *e = &s->qlist.items[r->file_idx];
                        const wchar_t *fp = e->original_path ? e->original_path : L"";
                        label = wcsrchr(fp, L'\\') ? wcsrchr(fp, L'\\') + 1 : fp;
                        dl_format_bytes(e->size_bytes, sz_buf, 32);
                    }
                }

                HFONT of = (HFONT)SelectObject(mem, r->is_group ? s->font_bold : s->font_ui);
                SetTextColor(mem, r->is_group ? DL_CLR_TEXT : DL_CLR_TEXT_MUTED);
                RECT rt = { x, y, text_right, y + rh };
                DrawTextW(mem, label, -1, &rt, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

                RECT rs = { w - dl_scale(12, d) - size_w, y, w - dl_scale(12, d), y + rh };
                SetTextColor(mem, DL_CLR_TEXT);
                DrawTextW(mem, sz_buf, -1, &rs, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
                SelectObject(mem, of);
            }
        }

        BitBlt(hdc, 0, 0, w, h, mem, 0, 0, SRCCOPY);
        SelectObject(mem, obmp);
        DeleteObject(bmp);
        DeleteDC(mem);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_LBUTTONDOWN: {
        SetFocus(hwnd);
        int mx = (int)(short)LOWORD(lp);
        int my = (int)(short)HIWORD(lp);
        int idx = (my + s->scroll_y) / s->row_height;
        if (idx >= 0 && idx < (int)s->rows_len) {
            s->selected_row = idx;
            const DisplayRow *r = &s->rows[idx];
            UINT d = s->dpi;
            int indent = r->is_group ? dl_scale(10, d) : dl_scale(38, d);
            int chk_x = indent + (r->is_group ? dl_scale(18, d) : 0);
            if (r->is_group && mx >= indent && mx < chk_x) {
                toggle_row_expand(s, (size_t)idx);
            } else if (mx >= chk_x && mx < chk_x + dl_scale(22, d)) {
                toggle_row_check(s, (size_t)idx);
            }
            update_dynamic_labels(s);
            InvalidateRect(hwnd, NULL, FALSE);
            InvalidateRect(s->hwnd, &s->rc_inspector, FALSE);
        }
        return 0;
    }
    case WM_LBUTTONDBLCLK: {
        int my = (int)(short)HIWORD(lp);
        int idx = (my + s->scroll_y) / s->row_height;
        if (idx >= 0 && idx < (int)s->rows_len) {
            toggle_row_expand(s, (size_t)idx);
        }
        return 0;
    }
    case WM_RBUTTONUP: {
        int my = (int)(short)HIWORD(lp);
        int idx = (my + s->scroll_y) / s->row_height;
        if (idx >= 0 && idx < (int)s->rows_len) {
            s->selected_row = idx;
            update_dynamic_labels(s);
            InvalidateRect(hwnd, NULL, FALSE);
            InvalidateRect(s->hwnd, &s->rc_inspector, FALSE);
            POINT pt = { (int)(short)LOWORD(lp), my };
            ClientToScreen(hwnd, &pt);
            show_context_menu(s, pt);
        }
        return 0;
    }
    case WM_MOUSEMOVE: {
        int my = (int)(short)HIWORD(lp);
        int idx = (my + s->scroll_y) / s->row_height;
        if (idx != s->hover_row) {
            s->hover_row = idx;
            InvalidateRect(hwnd, NULL, FALSE);
        }
        return 0;
    }
    case WM_MOUSEWHEEL: {
        int delta = GET_WHEEL_DELTA_WPARAM(wp);
        s->scroll_y -= (delta / 120) * s->row_height * 3;
        rebuild_display_rows(s);
        return 0;
    }
    case WM_VSCROLL: {
        RECT rc;
        GetClientRect(hwnd, &rc);
        int page = rc.bottom - rc.top;
        switch (LOWORD(wp)) {
            case SB_LINEUP:    s->scroll_y -= s->row_height; break;
            case SB_LINEDOWN:  s->scroll_y += s->row_height; break;
            case SB_PAGEUP:    s->scroll_y -= page; break;
            case SB_PAGEDOWN:  s->scroll_y += page; break;
            case SB_THUMBTRACK:
            case SB_THUMBPOSITION: {
                SCROLLINFO si = { sizeof(si), SIF_TRACKPOS, 0, 0, 0, 0, 0 };
                GetScrollInfo(hwnd, SB_VERT, &si);
                s->scroll_y = si.nTrackPos;
                break;
            }
        }
        rebuild_display_rows(s);
        return 0;
    }
    case WM_KEYDOWN: {
        if (wp == VK_DOWN && s->selected_row + 1 < (int)s->rows_len) {
            s->selected_row++;
            ensure_row_visible(s, s->selected_row);
            update_dynamic_labels(s);
            InvalidateRect(s->hwnd, &s->rc_inspector, FALSE);
            return 0;
        } else if (wp == VK_UP && s->selected_row > 0) {
            s->selected_row--;
            ensure_row_visible(s, s->selected_row);
            update_dynamic_labels(s);
            InvalidateRect(s->hwnd, &s->rc_inspector, FALSE);
            return 0;
        } else if (wp == VK_SPACE && s->selected_row >= 0) {
            toggle_row_check(s, (size_t)s->selected_row);
            return 0;
        } else if (wp == VK_RETURN && s->selected_row >= 0) {
            toggle_row_expand(s, (size_t)s->selected_row);
            return 0;
        }
        break;
    }
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

/* --- Background worker threads --- */

static void scan_progress_cb(const wchar_t *path, uint64_t files_seen,
                             uint64_t bytes_seen, void *user_ctx) {
    AppState *s = (AppState *)user_ctx;
    ScanProgressMsg *m = (ScanProgressMsg *)calloc(1, sizeof(ScanProgressMsg));
    if (!m) return;
    dl_wcs_copy(m->path, 260, path ? path : L"");
    m->files_seen = files_seen;
    m->bytes_seen = bytes_seen;
    if (!PostMessageW(s->hwnd, WM_APP_SCAN_PROGRESS, 0, (LPARAM)m)) {
        free(m);
    }
}

static DWORD WINAPI scan_thread_proc(LPVOID param) {
    AppState *s = (AppState *)param;
    DL_ScanOptions opts;
    dl_scan_options_init_defaults(&opts, s->mode);
    opts.custom_mask        = s->custom_mask;
    opts.old_installer_days = s->cfg.old_installer_days;
    opts.large_file_bytes   = (uint64_t)s->cfg.large_file_mb * 1024ULL * 1024ULL;
    opts.large_file_days    = s->cfg.large_file_days;
    opts.exclude_dirs       = (const wchar_t *const *)s->cfg.exclude_dirs;
    opts.exclude_count      = s->cfg.exclude_len;
    opts.cancel_flag        = &s->cancel_flag;
    opts.progress_fn        = scan_progress_cb;
    opts.progress_ctx       = s;

    memset(&s->pending_scan, 0, sizeof(s->pending_scan));
    dl_scan_run(&opts, &s->pending_scan);
    PostMessageW(s->hwnd, WM_APP_SCAN_DONE, 0, 0);
    return 0;
}

static void start_scan(AppState *s) {
    if (s->is_scanning || s->is_moving) return;
    s->running_mask = dl_detect_running_apps();
    InterlockedExchange(&s->cancel_flag, 0);
    s->is_scanning = true;
    dl_wcs_copy(s->progress_text, 280, L"Scanning...");
    s->stage = STAGE_LAUNCH;
    SendMessageW(s->c_progress, PBM_SETMARQUEE, TRUE, 30);
    layout_controls(s);

    s->worker = CreateThread(NULL, 0, scan_thread_proc, s, 0, NULL);
    if (!s->worker) {
        s->is_scanning = false;
        layout_controls(s);
    }
}

static DWORD WINAPI move_thread_proc(LPVOID param) {
    AppState *s = (AppState *)param;
    memset(&s->pending_move, 0, sizeof(s->pending_move));

    if (s->cfg.use_recycle_bin) {
        uint64_t ok_n = 0, fail_n = 0, ok_b = 0;
        for (size_t i = 0; i < s->pending_move_count; i++) {
            if (InterlockedCompareExchange(&s->cancel_flag, 0, 0) != 0) break;
            const wchar_t *one = s->pending_move_items[i].path;
            uint64_t d = 0, f = 0;
            dl_send_to_recycle_bin(&one, 1, NULL, &d, &f);
            ok_n += d;
            fail_n += f;
            if (d > 0) ok_b += s->pending_move_items[i].size_bytes;
        }
        s->pending_move.moved_count   = ok_n;
        s->pending_move.moved_bytes   = ok_b;
        s->pending_move.skipped_count = fail_n;
    } else {
        DL_SafetyContext sctx;
        wchar_t wb[MAX_PATH], pf[MAX_PATH], pf86[MAX_PATH], pd[MAX_PATH];
        wchar_t ur[MAX_PATH], cu[MAX_PATH], od[MAX_PATH], odc[MAX_PATH];
        dl_safety_init_live_context(&sctx, wb, pf, pf86, pd, ur, cu, od, odc, MAX_PATH);
        sctx.allow_admin_sys_caches = s->is_elevated;
        dl_quarantine_move_items(s->pending_move_items, s->pending_move_count,
                                 s->mode, s->cfg.data_dir, NULL, &sctx,
                                 &s->cancel_flag, &s->pending_move);
    }
    PostMessageW(s->hwnd, WM_APP_MOVE_DONE, 0, 0);
    return 0;
}

static void start_move_selected(AppState *s) {
    if (s->is_scanning || s->is_moving) return;
    uint64_t sb = 0, sf = 0;
    calc_review_selection(s, &sb, &sf);
    if (sf == 0) return;

    DL_QItemToMove *arr = (DL_QItemToMove *)malloc((size_t)sf * sizeof(DL_QItemToMove));
    if (!arr) return;
    size_t n = 0;
    for (size_t i = 0; i < s->scan.groups_len; i++) {
        const DL_ScanGroup *g = &s->scan.groups[i];
        if (g->is_info_only || g->risk == DL_RISK_IN_USE || !s->file_checked || !s->file_checked[i]) continue;
        for (size_t j = 0; j < g->files_len; j++) {
            if (s->file_checked[i][j] && n < (size_t)sf) {
                arr[n].path       = g->files[j].path;
                arr[n].category   = g->category;
                arr[n].title      = g->title;
                arr[n].size_bytes = g->files[j].disk_bytes;
                n++;
            }
        }
    }

    s->pending_move_items = arr;
    s->pending_move_count = n;
    s->is_moving = true;
    InterlockedExchange(&s->cancel_flag, 0);
    update_dynamic_labels(s);

    s->worker = CreateThread(NULL, 0, move_thread_proc, s, 0, NULL);
    if (!s->worker) {
        free(s->pending_move_items);
        s->pending_move_items = NULL;
        s->pending_move_count = 0;
        s->is_moving = false;
        update_dynamic_labels(s);
    }
}

static void show_preview_dialog(AppState *s) {
    wchar_t msg[4096];
    msg[0] = L'\0';
    dl_wcs_copy(msg, 4096, s->cfg.use_recycle_bin
        ? L"Preview (dry run — nothing moved yet)\nDestination: Windows Recycle Bin\n\n"
        : L"Preview (dry run — nothing moved yet)\nDestination: DiskLight Quarantine (frees 0 GB until emptied)\n\n");

    uint64_t total_b = 0, total_f = 0;
    for (size_t i = 0; i < s->scan.groups_len; i++) {
        const DL_ScanGroup *g = &s->scan.groups[i];
        if (g->is_info_only || g->risk == DL_RISK_IN_USE || !s->file_checked || !s->file_checked[i]) continue;
        uint64_t gb = 0, gf = 0;
        for (size_t j = 0; j < g->files_len; j++) {
            if (s->file_checked[i][j]) { gb += g->files[j].disk_bytes; gf++; }
        }
        if (gf > 0) {
            wchar_t sz[32], cnt[32], line[256];
            dl_format_bytes(gb, sz, 32);
            dl_format_count(gf, cnt, 32);
            swprintf(line, 256, L"\x2022 %ls:  %ls (%ls files)\n", g->title ? g->title : L"", sz, cnt);
            dl_wcs_append(msg, 4096, line);
            total_b += gb;
            total_f += gf;
        }
    }
    wchar_t tsz[32], tcnt[32], tail[160];
    dl_format_bytes(total_b, tsz, 32);
    dl_format_count(total_f, tcnt, 32);
    swprintf(tail, 160, L"\nTotal: %ls (%ls files)", tsz, tcnt);
    dl_wcs_append(msg, 4096, tail);
    MessageBoxW(s->hwnd, msg, L"DiskLight — Preview", MB_OK | MB_ICONINFORMATION);
}

/* --- Tiny Settings modal (pure Win32, DPI-safe) --- */

static HWND g_set_hwnd = NULL;

static LRESULT CALLBACK settings_wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    AppState *s = g_app;
    if (!s) return DefWindowProcW(hwnd, msg, wp, lp);

    switch (msg) {
    case WM_CREATE: {
        UINT d = GetDpiForWindow(hwnd);
        if (d == 0) d = s->dpi;
        int pad = dl_scale(20, d);
        int x = pad, y = dl_scale(18, d), w = dl_scale(430, d);
        HFONT f = s->font_ui, fb = s->font_bold;

        HWND hsh = CreateWindowW(L"STATIC", L"Storage location:", WS_CHILD | WS_VISIBLE,
                                 x, y, w, dl_scale(18, d), hwnd, NULL, s->hinst, NULL);
        set_ctrl_font(hsh, fb); y += dl_scale(20, d);

        wchar_t st_txt[600];
        swprintf(st_txt, 600, L"%ls  \x00B7  %ls%ls",
                 s->cfg.storage_mode == DL_STORAGE_PORTABLE ? L"Portable" : L"Standard",
                 s->cfg.data_dir,
                 s->cfg.storage_readonly_warning ? L"  (portable folder read-only)" : L"");
        HWND hs = CreateWindowW(L"STATIC", st_txt, WS_CHILD | WS_VISIBLE | SS_PATHELLIPSIS | SS_NOPREFIX,
                                x, y + dl_scale(2, d), w - dl_scale(66, d), dl_scale(20, d), hwnd, NULL, s->hinst, NULL);
        set_ctrl_font(hs, s->font_small);
        HWND hopen = CreateWindowW(L"BUTTON", L"Open", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                                   x + w - dl_scale(58, d), y - dl_scale(2, d), dl_scale(58, d), dl_scale(24, d),
                                   hwnd, (HMENU)(INT_PTR)IDC_SET_OPEN_DIR, s->hinst, NULL);
        set_ctrl_font(hopen, s->font_small);
        y += dl_scale(32, d);

        HWND hd = CreateWindowW(L"STATIC", L"Destination when cleaning:", WS_CHILD | WS_VISIBLE,
                                x, y, w, dl_scale(20, d), hwnd, NULL, s->hinst, NULL);
        set_ctrl_font(hd, fb); y += dl_scale(22, d);

        HWND rq = CreateWindowW(L"BUTTON", L"DiskLight Quarantine (recommended \x2014 grouped Undo)",
                                WS_CHILD | WS_VISIBLE | BS_AUTORADIOBUTTON | WS_GROUP | WS_TABSTOP,
                                x, y, w, dl_scale(22, d), hwnd, (HMENU)(INT_PTR)IDC_SET_DEST_Q, s->hinst, NULL);
        set_ctrl_font(rq, f); y += dl_scale(24, d);
        HWND rr = CreateWindowW(L"BUTTON", L"Windows Recycle Bin (size-limited, no grouped Undo)",
                                WS_CHILD | WS_VISIBLE | BS_AUTORADIOBUTTON | WS_TABSTOP,
                                x, y, w, dl_scale(22, d), hwnd, (HMENU)(INT_PTR)IDC_SET_DEST_RB, s->hinst, NULL);
        set_ctrl_font(rr, f); y += dl_scale(36, d);
        SendMessageW(s->cfg.use_recycle_bin ? rr : rq, BM_SETCHECK, BST_CHECKED, 0);

        HWND ht = CreateWindowW(L"STATIC", L"Thresholds:", WS_CHILD | WS_VISIBLE,
                                x, y, w, dl_scale(20, d), hwnd, NULL, s->hinst, NULL);
        set_ctrl_font(ht, fb); y += dl_scale(26, d);

        const wchar_t *labels[4] = {
            L"Old installers (days):", L"Large file min size (MB):",
            L"Large file untouched (days):", L"Quarantine warning (GB):"
        };
        int ids[4] = { IDC_SET_OLD_DAYS, IDC_SET_LARGE_MB, IDC_SET_LARGE_DAYS, IDC_SET_WARN_GB };
        uint32_t vals[4] = { s->cfg.old_installer_days, s->cfg.large_file_mb,
                             s->cfg.large_file_days, s->cfg.warn_quarantine_gb };
        for (int i = 0; i < 4; i++) {
            HWND hl = CreateWindowW(L"STATIC", labels[i], WS_CHILD | WS_VISIBLE,
                                    x, y + dl_scale(3, d), dl_scale(220, d), dl_scale(22, d),
                                    hwnd, NULL, s->hinst, NULL);
            set_ctrl_font(hl, f);
            wchar_t vbuf[32];
            swprintf(vbuf, 32, L"%u", vals[i]);
            HWND he = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", vbuf,
                                      WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_NUMBER | ES_RIGHT,
                                      x + dl_scale(230, d), y, dl_scale(84, d), dl_scale(24, d),
                                      hwnd, (HMENU)(INT_PTR)ids[i], s->hinst, NULL);
            set_ctrl_font(he, f);
            y += dl_scale(32, d);
        }

        y += dl_scale(10, d);
        HWND hx = CreateWindowW(L"STATIC", L"Excluded folders (never scanned or cleaned):",
                                WS_CHILD | WS_VISIBLE, x, y, w, dl_scale(20, d), hwnd, NULL, s->hinst, NULL);
        set_ctrl_font(hx, fb); y += dl_scale(24, d);

        HWND lb = CreateWindowExW(WS_EX_CLIENTEDGE, L"LISTBOX", NULL,
                                  WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_TABSTOP | LBS_NOTIFY | LBS_NOINTEGRALHEIGHT,
                                  x, y, w - dl_scale(96, d), dl_scale(88, d),
                                  hwnd, (HMENU)(INT_PTR)IDC_SET_EXCL_LIST, s->hinst, NULL);
        set_ctrl_font(lb, s->font_small);
        for (size_t i = 0; i < s->cfg.exclude_len; i++) {
            SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)s->cfg.exclude_dirs[i]);
        }
        HWND hadd = CreateWindowW(L"BUTTON", L"Add...", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                                  x + w - dl_scale(88, d), y, dl_scale(88, d), dl_scale(28, d),
                                  hwnd, (HMENU)(INT_PTR)IDC_SET_EXCL_ADD, s->hinst, NULL);
        HWND hrm = CreateWindowW(L"BUTTON", L"Remove", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                                 x + w - dl_scale(88, d), y + dl_scale(34, d), dl_scale(88, d), dl_scale(28, d),
                                 hwnd, (HMENU)(INT_PTR)IDC_SET_EXCL_REMOVE, s->hinst, NULL);
        set_ctrl_font(hadd, f);
        set_ctrl_font(hrm, f);
        y += dl_scale(106, d);

        HWND hok = CreateWindowW(L"BUTTON", L"Save", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
                                 x + w - dl_scale(178, d), y, dl_scale(84, d), dl_scale(32, d),
                                 hwnd, (HMENU)(INT_PTR)IDC_SET_SAVE, s->hinst, NULL);
        HWND hcn = CreateWindowW(L"BUTTON", L"Cancel", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                                 x + w - dl_scale(84, d), y, dl_scale(84, d), dl_scale(32, d),
                                 hwnd, (HMENU)(INT_PTR)IDC_SET_CANCEL, s->hinst, NULL);
        set_ctrl_font(hok, fb);
        set_ctrl_font(hcn, f);
        return 0;
    }
    case WM_CTLCOLORSTATIC: {
        HDC hdc = (HDC)wp;
        SetBkMode(hdc, OPAQUE);
        SetBkColor(hdc, DL_CLR_BG_WHITE);
        SetTextColor(hdc, DL_CLR_TEXT);
        return (LRESULT)s->br_white;
    }
    case WM_CTLCOLORBTN: {
        HDC hdc = (HDC)wp;
        SetBkColor(hdc, DL_CLR_BG_WHITE);
        return (LRESULT)s->br_white;
    }
    case WM_ERASEBKGND: {
        HDC hdc = (HDC)wp;
        RECT rc;
        GetClientRect(hwnd, &rc);
        FillRect(hdc, &rc, s->br_white);
        return 1;
    }
    case WM_COMMAND: {
        int id = LOWORD(wp);
        if (id == IDC_SET_OPEN_DIR) {
            open_in_explorer(s->cfg.data_dir);
            return 0;
        } else if (id == IDC_SET_EXCL_ADD) {
            IFileOpenDialog *dlg = NULL;
            HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
            bool did_init = SUCCEEDED(hr);
            if (SUCCEEDED(CoCreateInstance(&CLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER,
                                           &IID_IFileOpenDialog, (void **)&dlg)) && dlg) {
                DWORD fopts = 0;
                if (SUCCEEDED(dlg->lpVtbl->GetOptions(dlg, &fopts))) {
                    dlg->lpVtbl->SetOptions(dlg, fopts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST);
                }
                dlg->lpVtbl->SetTitle(dlg, L"Choose a folder to exclude from DiskLight");
                if (SUCCEEDED(dlg->lpVtbl->Show(dlg, hwnd))) {
                    IShellItem *item = NULL;
                    if (SUCCEEDED(dlg->lpVtbl->GetResult(dlg, &item)) && item) {
                        PWSTR path = NULL;
                        if (SUCCEEDED(item->lpVtbl->GetDisplayName(item, SIGDN_FILESYSPATH, &path)) && path) {
                            if (dl_config_add_exclude(&s->cfg, path)) {
                                HWND lb = GetDlgItem(hwnd, IDC_SET_EXCL_LIST);
                                SendMessageW(lb, LB_ADDSTRING, 0,
                                             (LPARAM)s->cfg.exclude_dirs[s->cfg.exclude_len - 1]);
                            }
                            CoTaskMemFree(path);
                        }
                        item->lpVtbl->Release(item);
                    }
                }
                dlg->lpVtbl->Release(dlg);
            }
            if (did_init) CoUninitialize();
            return 0;
        } else if (id == IDC_SET_EXCL_REMOVE) {
            HWND lb = GetDlgItem(hwnd, IDC_SET_EXCL_LIST);
            int sel = (int)SendMessageW(lb, LB_GETCURSEL, 0, 0);
            if (sel >= 0 && (size_t)sel < s->cfg.exclude_len) {
                dl_config_remove_exclude(&s->cfg, (size_t)sel);
                SendMessageW(lb, LB_DELETESTRING, (WPARAM)sel, 0);
            }
            return 0;
        } else if (id == IDC_SET_SAVE) {
            s->cfg.use_recycle_bin = (IsDlgButtonChecked(hwnd, IDC_SET_DEST_RB) == BST_CHECKED);
            UINT v1 = GetDlgItemInt(hwnd, IDC_SET_OLD_DAYS, NULL, FALSE);
            UINT v2 = GetDlgItemInt(hwnd, IDC_SET_LARGE_MB, NULL, FALSE);
            UINT v3 = GetDlgItemInt(hwnd, IDC_SET_LARGE_DAYS, NULL, FALSE);
            UINT v4 = GetDlgItemInt(hwnd, IDC_SET_WARN_GB, NULL, FALSE);
            if (v1 >= 1 && v1 <= 3650) s->cfg.old_installer_days = v1;
            if (v2 >= 1 && v2 <= 1048576) s->cfg.large_file_mb = v2;
            if (v3 <= 3650) s->cfg.large_file_days = v3;
            if (v4 >= 1 && v4 <= 1024) s->cfg.warn_quarantine_gb = v4;
            dl_config_save(&s->cfg);
            InvalidateRect(s->hwnd, NULL, FALSE);
            DestroyWindow(hwnd);
            return 0;
        } else if (id == IDC_SET_CANCEL) {
            DestroyWindow(hwnd);
            return 0;
        }
        break;
    }
    case WM_KEYDOWN:
        if (wp == VK_ESCAPE) {
            DestroyWindow(hwnd);
            return 0;
        }
        break;
    case WM_CLOSE:
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        EnableWindow(s->hwnd, TRUE);
        SetForegroundWindow(s->hwnd);
        g_set_hwnd = NULL;
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void open_settings_modal(AppState *s) {
    if (g_set_hwnd) return;
    UINT d = s->dpi;
    DWORD style   = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE;
    DWORD exStyle = WS_EX_DLGMODALFRAME | WS_EX_CONTROLPARENT;

    /* Compute exact outer window size from desired client area (18+20+32+22+24+36+26+128+10+24+106+32 = 478 + 30 pad). */
    RECT cr = { 0, 0, dl_scale(470, d), dl_scale(508, d) };
    AdjustWindowRectExForDpi(&cr, style, FALSE, exStyle, d);
    int sw = cr.right - cr.left;
    int sh = cr.bottom - cr.top;

    RECT pr;
    GetWindowRect(s->hwnd, &pr);
    int sx = pr.left + ((pr.right - pr.left) - sw) / 2;
    int sy = pr.top + ((pr.bottom - pr.top) - sh) / 2;

    EnableWindow(s->hwnd, FALSE);
    g_set_hwnd = CreateWindowExW(exStyle, kSetClass, L"DiskLight Settings",
                                 style, sx, sy, sw, sh, s->hwnd, NULL, s->hinst, NULL);
}

/* --- Main Window Proc --- */

static void restart_as_admin(AppState *s) {
    if (s->is_elevated) return;
    wchar_t exe[MAX_PATH * 2];
    if (GetModuleFileNameW(NULL, exe, MAX_PATH * 2) == 0) return;
    if ((INT_PTR)ShellExecuteW(s->hwnd, L"runas", exe, NULL, NULL, SW_SHOWNORMAL) > 32) {
        PostMessageW(s->hwnd, WM_CLOSE, 0, 0);
    }
}

static void restore_indices_with_notice(AppState *s, const size_t *idx, size_t n) {
    if (!idx || n == 0) return;
    DL_QRestoreResult rr;
    dl_quarantine_restore_indices(&s->qlist, idx, n, &rr);
    wchar_t msg[256];
    if (rr.renamed_count > 0) {
        swprintf(msg, 256, L"Restored %llu file(s).\n%llu file(s) already existed and were restored as '(restored)' copies without overwriting.",
                 (unsigned long long)rr.restored_count, (unsigned long long)rr.renamed_count);
    } else {
        swprintf(msg, 256, L"Restored %llu file(s).", (unsigned long long)rr.restored_count);
    }
    MessageBoxW(s->hwnd, msg, L"DiskLight \x2014 Restore", MB_OK | MB_ICONINFORMATION);
    refresh_drives_and_quarantine(s);
    layout_controls(s);
}

static void handle_restore_selected(AppState *s) {
    if (!s->q_checked || s->qlist.len == 0) return;
    size_t *idx = (size_t *)malloc(s->qlist.len * sizeof(size_t));
    if (!idx) return;
    size_t n = 0;
    for (size_t i = 0; i < s->qlist.len; i++) {
        if (s->q_checked[i]) idx[n++] = i;
    }
    restore_indices_with_notice(s, idx, n);
    free(idx);
}

static void handle_delete_selected(AppState *s, bool empty_all) {
    if (s->qlist.len == 0) return;
    uint64_t bytes = 0, count = 0;
    if (empty_all) {
        bytes = s->q_total_bytes;
        count = s->qlist.len;
    } else {
        calc_q_selection(s, &bytes, &count);
    }
    if (count == 0) return;

    wchar_t sz[32], cnt[32], prompt[420];
    dl_format_bytes(bytes, sz, 32);
    dl_format_count(count, cnt, 32);

    if (s->active_drive < s->drive_count) {
        wchar_t f1[32], f2[32];
        uint64_t cur_free = s->drives[s->active_drive].free_bytes;
        uint64_t est_gain = empty_all ? s->drives[s->active_drive].quarantine_bytes : bytes;
        dl_format_bytes(cur_free, f1, 32);
        dl_format_bytes(cur_free + est_gain, f2, 32);
        swprintf(prompt, 420,
                 L"Permanently delete %ls file(s) (%ls) from Quarantine?\n\n"
                 L"Estimated %lc: free space:  %ls  \x2192  %ls\n"
                 L"This cannot be undone (files bypass Recycle Bin).",
                 cnt, sz, s->drives[s->active_drive].root[0], f1, f2);
    } else {
        swprintf(prompt, 420,
                 L"Permanently delete %ls file(s) (%ls) from Quarantine?\n\n"
                 L"This cannot be undone (files bypass Recycle Bin).", cnt, sz);
    }
    const wchar_t *confirm_title = empty_all
        ? L"DiskLight \x2014 Empty Quarantine?"
        : L"DiskLight \x2014 Permanently Delete?";
    if (MessageBoxW(s->hwnd, prompt, confirm_title,
                    MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES) {
        return;
    }

    DL_QDeleteResult dr;
    memset(&dr, 0, sizeof(dr));
    if (empty_all) {
        dl_quarantine_empty_all(&s->qlist, &dr);
    } else {
        size_t *idx = (size_t *)malloc(s->qlist.len * sizeof(size_t));
        if (idx) {
            size_t n = 0;
            for (size_t i = 0; i < s->qlist.len; i++) {
                if (s->q_checked[i]) idx[n++] = i;
            }
            dl_quarantine_delete_indices(&s->qlist, idx, n, &dr);
            free(idx);
        }
    }
    refresh_drives_and_quarantine(s);
    layout_controls(s);

    wchar_t dcnt[32], dsz[32], dmsg[320];
    dl_format_count(dr.deleted_count, dcnt, 32);
    dl_format_bytes(dr.deleted_bytes, dsz, 32);
    if (s->active_drive < s->drive_count) {
        wchar_t now_free[32];
        dl_format_bytes(s->drives[s->active_drive].free_bytes, now_free, 32);
        swprintf(dmsg, 320,
                 L"Permanently deleted %ls file(s).\n"
                 L"Space freed: %ls  (%lc: now has %ls free).",
                 dcnt, dsz, s->drives[s->active_drive].root[0], now_free);
    } else {
        swprintf(dmsg, 320, L"Permanently deleted %ls file(s).\nSpace freed: %ls.", dcnt, dsz);
    }
    MessageBoxW(s->hwnd, dmsg, L"DiskLight \x2014 Space Freed", MB_OK | MB_ICONINFORMATION);
}

static LRESULT CALLBACK main_wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    AppState *s = g_app;
    if (!s) return DefWindowProcW(hwnd, msg, wp, lp);

    switch (msg) {
    case WM_CREATE: {
        s->hwnd = hwnd;
        s->dpi = GetDpiForWindow(hwnd);
        if (s->dpi == 0) s->dpi = 96;
        rebuild_fonts(s);

        s->br_white = CreateSolidBrush(DL_CLR_BG_WHITE);
        s->br_strip = CreateSolidBrush(DL_CLR_BG_STRIP);
        s->br_accent = CreateSolidBrush(DL_CLR_ACCENT);
        s->br_amber_hatch = CreateHatchBrush(HS_FDIAGONAL, DL_CLR_AMBER_STRIPE_B);
        s->br_amber_bg = CreateSolidBrush(DL_CLR_WARN_BG);

        /* Top strip */
        s->c_btn_admin    = CreateWindowW(L"BUTTON", L"Restart as Admin", WS_CHILD | WS_VISIBLE, 0, 0, 148, 28, hwnd, (HMENU)(INT_PTR)IDC_BTN_ADMIN, s->hinst, NULL);
        s->c_btn_q        = CreateWindowW(L"BUTTON", L"Quarantine", WS_CHILD | WS_VISIBLE, 0, 0, 102, 28, hwnd, (HMENU)(INT_PTR)IDC_BTN_Q, s->hinst, NULL);
        s->c_btn_settings = CreateWindowW(L"BUTTON", L"\x2699", WS_CHILD | WS_VISIBLE, 0, 0, 36, 28, hwnd, (HMENU)(INT_PTR)IDC_BTN_SETTINGS, s->hinst, NULL);

        /* Stage 1 Launch */
        s->c_btn_banner_open_q  = CreateWindowW(L"BUTTON", L"Open Quarantine", WS_CHILD, 0, 0, 120, 28, hwnd, (HMENU)(INT_PTR)IDC_BTN_BANNER_OPEN_Q, s->hinst, NULL);
        s->c_btn_banner_recheck = CreateWindowW(L"BUTTON", L"Re-check", WS_CHILD, 0, 0, 90, 28, hwnd, (HMENU)(INT_PTR)IDC_BTN_BANNER_RECHECK, s->hinst, NULL);

        s->c_r_light  = CreateWindowW(L"BUTTON", L"Light Clean   \x2014  Safest junk only (temp, closed browser & app caches, crash dumps).", WS_CHILD | WS_VISIBLE | BS_AUTORADIOBUTTON | WS_GROUP, 0, 0, 500, 28, hwnd, (HMENU)(INT_PTR)IDC_RADIO_LIGHT, s->hinst, NULL);
        s->c_r_deep   = CreateWindowW(L"BUTTON", L"Deep Clean   \x2014  Adds sensitive space-hogs (unchecked) & Windows-managed info rows.", WS_CHILD | WS_VISIBLE | BS_AUTORADIOBUTTON, 0, 0, 500, 28, hwnd, (HMENU)(INT_PTR)IDC_RADIO_DEEP, s->hinst, NULL);
        s->c_r_custom = CreateWindowW(L"BUTTON", L"Custom   \x2014  Pick exact categories to scan.", WS_CHILD | WS_VISIBLE | BS_AUTORADIOBUTTON, 0, 0, 500, 28, hwnd, (HMENU)(INT_PTR)IDC_RADIO_CUSTOM, s->hinst, NULL);
        SendMessageW(s->c_r_light, BM_SETCHECK, BST_CHECKED, 0);

        s->c_chk_temp   = CreateWindowW(L"BUTTON", L"User Temp Files", WS_CHILD | BS_AUTOCHECKBOX, 0, 0, 200, 24, hwnd, (HMENU)(INT_PTR)IDC_CHK_C_TEMP, s->hinst, NULL);
        s->c_chk_caches = CreateWindowW(L"BUTTON", L"Browser & App Caches", WS_CHILD | BS_AUTOCHECKBOX, 0, 0, 200, 24, hwnd, (HMENU)(INT_PTR)IDC_CHK_C_CACHES, s->hinst, NULL);
        s->c_chk_dumps  = CreateWindowW(L"BUTTON", L"Crash Dumps", WS_CHILD | BS_AUTOCHECKBOX, 0, 0, 200, 24, hwnd, (HMENU)(INT_PTR)IDC_CHK_C_DUMPS, s->hinst, NULL);
        s->c_chk_inst   = CreateWindowW(L"BUTTON", L"Old Installers (30d+)", WS_CHILD | BS_AUTOCHECKBOX, 0, 0, 200, 24, hwnd, (HMENU)(INT_PTR)IDC_CHK_C_INSTALLERS, s->hinst, NULL);
        s->c_chk_large  = CreateWindowW(L"BUTTON", L"Large Old Files (100 MB+, 90d+)", WS_CHILD | BS_AUTOCHECKBOX, 0, 0, 240, 24, hwnd, (HMENU)(INT_PTR)IDC_CHK_C_LARGE, s->hinst, NULL);
        s->c_chk_info   = CreateWindowW(L"BUTTON", L"Windows-managed Info Rows", WS_CHILD | BS_AUTOCHECKBOX, 0, 0, 220, 24, hwnd, (HMENU)(INT_PTR)IDC_CHK_C_INFO, s->hinst, NULL);
        s->c_chk_dups   = CreateWindowW(L"BUTTON", L"Duplicate Files (personal folders)", WS_CHILD | BS_AUTOCHECKBOX, 0, 0, 230, 24, hwnd, (HMENU)(INT_PTR)IDC_CHK_C_DUPS, s->hinst, NULL);

        s->c_btn_start  = CreateWindowW(L"BUTTON", L"Start Light Scan", WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, 0, 0, 200, 38, hwnd, (HMENU)(INT_PTR)IDC_BTN_START_SCAN, s->hinst, NULL);
        s->c_progress   = CreateWindowW(PROGRESS_CLASSW, NULL, WS_CHILD | PBS_MARQUEE, 0, 0, 300, 22, hwnd, (HMENU)(INT_PTR)IDC_PROGRESS_SCAN, s->hinst, NULL);
        s->c_btn_cancel = CreateWindowW(L"BUTTON", L"Cancel", WS_CHILD, 0, 0, 96, 30, hwnd, (HMENU)(INT_PTR)IDC_BTN_CANCEL_SCAN, s->hinst, NULL);

        /* Stage 2 Review */
        s->c_pill_all     = CreateWindowW(L"BUTTON", L"All", WS_CHILD, 0, 0, 100, 28, hwnd, (HMENU)(INT_PTR)IDC_PILL_ALL, s->hinst, NULL);
        s->c_pill_safe    = CreateWindowW(L"BUTTON", L"Safe", WS_CHILD, 0, 0, 100, 28, hwnd, (HMENU)(INT_PTR)IDC_PILL_SAFE, s->hinst, NULL);
        s->c_pill_check   = CreateWindowW(L"BUTTON", L"Check", WS_CHILD, 0, 0, 100, 28, hwnd, (HMENU)(INT_PTR)IDC_PILL_CHECK, s->hinst, NULL);
        s->c_pill_info    = CreateWindowW(L"BUTTON", L"Info", WS_CHILD, 0, 0, 100, 28, hwnd, (HMENU)(INT_PTR)IDC_PILL_INFO, s->hinst, NULL);
        s->c_pill_skipped = CreateWindowW(L"BUTTON", L"Skipped", WS_CHILD, 0, 0, 110, 28, hwnd, (HMENU)(INT_PTR)IDC_PILL_SKIPPED, s->hinst, NULL);

        s->c_edit_filter  = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | ES_AUTOHSCROLL, 0, 0, 240, 26, hwnd, (HMENU)(INT_PTR)IDC_EDIT_FILTER, s->hinst, NULL);
        SendMessageW(s->c_edit_filter, EM_SETCUEBANNER, TRUE, (LPARAM)L"Filter... (Ctrl+F)");
        s->c_btn_sel_safe = CreateWindowW(L"BUTTON", L"Select Safe", WS_CHILD, 0, 0, 84, 26, hwnd, (HMENU)(INT_PTR)IDC_BTN_SEL_SAFE, s->hinst, NULL);
        s->c_btn_sel_none = CreateWindowW(L"BUTTON", L"None", WS_CHILD, 0, 0, 68, 26, hwnd, (HMENU)(INT_PTR)IDC_BTN_SEL_NONE, s->hinst, NULL);

        s->hwnd_list = CreateWindowW(kListClass, NULL, WS_CHILD | WS_VSCROLL, 0, 0, 400, 300, hwnd, (HMENU)(INT_PTR)IDC_LIST_MAIN, s->hinst, NULL);

        s->c_btn_ins_open    = CreateWindowW(L"BUTTON", L"Open in Explorer", WS_CHILD, 0, 0, 120, 28, hwnd, (HMENU)(INT_PTR)IDC_BTN_INS_OPEN, s->hinst, NULL);
        s->c_btn_ins_cmd     = CreateWindowW(L"BUTTON", L"Copy command", WS_CHILD, 0, 0, 124, 28, hwnd, (HMENU)(INT_PTR)IDC_BTN_INS_COPY_CMD, s->hinst, NULL);
        s->c_btn_ins_recheck = CreateWindowW(L"BUTTON", L"Re-check", WS_CHILD, 0, 0, 96, 28, hwnd, (HMENU)(INT_PTR)IDC_BTN_INS_RECHECK, s->hinst, NULL);

        s->c_btn_back_modes = CreateWindowW(L"BUTTON", L"\x2190 Modes", WS_CHILD, 0, 0, 100, 30, hwnd, (HMENU)(INT_PTR)IDC_BTN_BACK_MODES, s->hinst, NULL);
        s->c_btn_preview    = CreateWindowW(L"BUTTON", L"Preview", WS_CHILD, 0, 0, 92, 30, hwnd, (HMENU)(INT_PTR)IDC_BTN_PREVIEW, s->hinst, NULL);
        s->c_btn_move       = CreateWindowW(L"BUTTON", L"Move \x2192", WS_CHILD | BS_OWNERDRAW, 0, 0, 150, 30, hwnd, (HMENU)(INT_PTR)IDC_BTN_MOVE, s->hinst, NULL);

        /* Stage 3 Quarantine */
        s->c_combo_q_group = CreateWindowW(L"COMBOBOX", NULL, WS_CHILD | CBS_DROPDOWNLIST, 0, 0, 130, 120, hwnd, (HMENU)(INT_PTR)IDC_COMBO_Q_GROUP, s->hinst, NULL);
        SendMessageW(s->c_combo_q_group, CB_ADDSTRING, 0, (LPARAM)L"Category");
        SendMessageW(s->c_combo_q_group, CB_ADDSTRING, 0, (LPARAM)L"Session");
        SendMessageW(s->c_combo_q_group, CB_ADDSTRING, 0, (LPARAM)L"Oldest");
        SendMessageW(s->c_combo_q_group, CB_SETCURSEL, 0, 0);

        s->c_combo_q_auto = CreateWindowW(L"COMBOBOX", NULL, WS_CHILD | CBS_DROPDOWNLIST, 0, 0, 120, 120, hwnd, (HMENU)(INT_PTR)IDC_COMBO_Q_AUTO, s->hinst, NULL);
        SendMessageW(s->c_combo_q_auto, CB_ADDSTRING, 0, (LPARAM)L"Never");
        SendMessageW(s->c_combo_q_auto, CB_ADDSTRING, 0, (LPARAM)L"7 days");
        SendMessageW(s->c_combo_q_auto, CB_ADDSTRING, 0, (LPARAM)L"30 days");
        SendMessageW(s->c_combo_q_auto, CB_ADDSTRING, 0, (LPARAM)L"90 days");
        int asel = (s->cfg.auto_empty_days == 7) ? 1 :
                   (s->cfg.auto_empty_days == 30) ? 2 :
                   (s->cfg.auto_empty_days == 90) ? 3 : 0;
        SendMessageW(s->c_combo_q_auto, CB_SETCURSEL, (WPARAM)asel, 0);

        s->c_btn_q_back    = CreateWindowW(L"BUTTON", L"\x2190 Scan", WS_CHILD, 0, 0, 96, 30, hwnd, (HMENU)(INT_PTR)IDC_BTN_Q_BACK_SCAN, s->hinst, NULL);
        s->c_btn_q_restore = CreateWindowW(L"BUTTON", L"Restore Selected", WS_CHILD, 0, 0, 136, 30, hwnd, (HMENU)(INT_PTR)IDC_BTN_Q_RESTORE, s->hinst, NULL);
        s->c_btn_q_delete  = CreateWindowW(L"BUTTON", L"Delete Selected", WS_CHILD, 0, 0, 176, 30, hwnd, (HMENU)(INT_PTR)IDC_BTN_Q_DELETE, s->hinst, NULL);
        s->c_btn_q_empty   = CreateWindowW(L"BUTTON", L"Empty All", WS_CHILD, 0, 0, 156, 30, hwnd, (HMENU)(INT_PTR)IDC_BTN_Q_EMPTY_ALL, s->hinst, NULL);

        /* Apply Segoe UI fonts uniformly */
        HWND ctrls[] = {
            s->c_btn_admin, s->c_btn_q, s->c_btn_settings, s->c_btn_banner_open_q, s->c_btn_banner_recheck,
            s->c_r_light, s->c_r_deep, s->c_r_custom,
            s->c_chk_temp, s->c_chk_caches, s->c_chk_dumps, s->c_chk_inst, s->c_chk_large, s->c_chk_info, s->c_chk_dups,
            s->c_btn_cancel, s->c_pill_all, s->c_pill_safe, s->c_pill_check, s->c_pill_info, s->c_pill_skipped,
            s->c_edit_filter, s->c_btn_sel_safe, s->c_btn_sel_none,
            s->c_btn_ins_open, s->c_btn_ins_cmd, s->c_btn_ins_recheck,
            s->c_btn_back_modes, s->c_btn_preview, s->c_btn_move,
            s->c_combo_q_group, s->c_combo_q_auto,
            s->c_btn_q_back, s->c_btn_q_restore, s->c_btn_q_delete, s->c_btn_q_empty
        };
        for (size_t i = 0; i < sizeof(ctrls) / sizeof(ctrls[0]); i++) set_ctrl_font(ctrls[i], s->font_ui);
        set_ctrl_font(s->c_btn_start, s->font_bold);
        set_ctrl_font(s->c_btn_move, s->font_bold);

        layout_controls(s);
        return 0;
    }
    case WM_SIZE:
        layout_controls(s);
        return 0;
    case WM_GETMINMAXINFO: {
        MINMAXINFO *mmi = (MINMAXINFO *)lp;
        mmi->ptMinTrackSize.x = dl_scale(880, s->dpi ? s->dpi : 96);
        mmi->ptMinTrackSize.y = dl_scale(540, s->dpi ? s->dpi : 96);
        return 0;
    }
    case WM_DPICHANGED: {
        s->dpi = HIWORD(wp);
        rebuild_fonts(s);
        RECT *nr = (RECT *)lp;
        SetWindowPos(hwnd, NULL, nr->left, nr->top, nr->right - nr->left, nr->bottom - nr->top,
                     SWP_NOZORDER | SWP_NOACTIVATE);
        layout_controls(s);
        return 0;
    }
    case WM_ERASEBKGND:
        return 1;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hwnd, &ps);
        RECT rc;
        GetClientRect(hwnd, &rc);
        int w = rc.right - rc.left, h = rc.bottom - rc.top;

        HDC mem = CreateCompatibleDC(hdc);
        HBITMAP bmp = CreateCompatibleBitmap(hdc, w, h);
        HBITMAP obmp = (HBITMAP)SelectObject(mem, bmp);

        FillRect(mem, &rc, s->br_white);
        paint_top_strip(s, mem);

        if (s->stage == STAGE_LAUNCH) {
            paint_launch_stage(s, mem, w, h);
        } else {
            if (s->stage == STAGE_QUARANTINE) {
                paint_quarantine_header(s, mem, w);
            }
            paint_inspector(s, mem);
            paint_status_bar(s, mem);
        }

        BitBlt(hdc, 0, 0, w, h, mem, 0, 0, SRCCOPY);
        SelectObject(mem, obmp);
        DeleteObject(bmp);
        DeleteDC(mem);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_SETCURSOR: {
        if (LOWORD(lp) == HTCLIENT && s->drive_count > 1) {
            POINT pt;
            GetCursorPos(&pt);
            ScreenToClient(hwnd, &pt);
            if (PtInRect(&s->rc_drive_hit, pt)) {
                SetCursor(LoadCursorW(NULL, IDC_HAND));
                return TRUE;
            }
        }
        break;
    }
    case WM_LBUTTONDOWN: {
        POINT pt = { (int)(short)LOWORD(lp), (int)(short)HIWORD(lp) };
        if (s->drive_count > 1 && PtInRect(&s->rc_drive_hit, pt)) {
            s->active_drive = (s->active_drive + 1) % s->drive_count;
            InvalidateRect(hwnd, &s->rc_top, FALSE);
            if (s->stage == STAGE_QUARANTINE) {
                InvalidateRect(hwnd, NULL, FALSE);
            }
        }
        return 0;
    }
    case WM_DRAWITEM: {
        const DRAWITEMSTRUCT *di = (const DRAWITEMSTRUCT *)lp;
        if (di && di->CtlType == ODT_BUTTON &&
            (di->CtlID == IDC_BTN_START_SCAN || di->CtlID == IDC_BTN_MOVE)) {
            bool disabled = (di->itemState & ODS_DISABLED) != 0;
            bool pressed  = (di->itemState & ODS_SELECTED) != 0;
            COLORREF bg = disabled ? RGB(216, 222, 230) :
                          pressed  ? DL_CLR_ACCENT_DARK : DL_CLR_ACCENT;
            COLORREF fg = disabled ? RGB(108, 118, 129) : RGB(255, 255, 255);

            HBRUSH br = CreateSolidBrush(bg);
            HPEN pen = CreatePen(PS_SOLID, 1, bg);
            HBRUSH ob = (HBRUSH)SelectObject(di->hDC, br);
            HPEN op = (HPEN)SelectObject(di->hDC, pen);
            RoundRect(di->hDC, di->rcItem.left, di->rcItem.top,
                      di->rcItem.right, di->rcItem.bottom, 6, 6);
            SelectObject(di->hDC, op);
            SelectObject(di->hDC, ob);
            DeleteObject(pen);
            DeleteObject(br);

            wchar_t txt[128] = L"";
            GetWindowTextW(di->hwndItem, txt, 128);
            SetBkMode(di->hDC, TRANSPARENT);
            SetTextColor(di->hDC, fg);
            HFONT of = (HFONT)SelectObject(di->hDC, s->font_bold);
            RECT tr = di->rcItem;
            DrawTextW(di->hDC, txt, -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            SelectObject(di->hDC, of);
            if (di->itemState & ODS_FOCUS) {
                RECT fr = di->rcItem;
                InflateRect(&fr, -3, -3);
                DrawFocusRect(di->hDC, &fr);
            }
            return TRUE;
        }
        break;
    }
    case WM_CTLCOLORSTATIC: {
        HDC hdc = (HDC)wp;
        SetBkColor(hdc, DL_CLR_BG_WHITE);
        SetTextColor(hdc, DL_CLR_TEXT);
        return (LRESULT)s->br_white;
    }
    case WM_APP_SCAN_PROGRESS: {
        ScanProgressMsg *m = (ScanProgressMsg *)lp;
        if (m) {
            wchar_t sz[32], cnt[32];
            dl_format_bytes(m->bytes_seen, sz, 32);
            dl_format_count(m->files_seen, cnt, 32);
            swprintf(s->progress_text, 280, L"%ls files (%ls)  \x00B7  %ls", cnt, sz, m->path);
            free(m);
            InvalidateRect(hwnd, NULL, FALSE);
        }
        return 0;
    }
    case WM_APP_SCAN_DONE: {
        if (s->worker) { WaitForSingleObject(s->worker, INFINITE); CloseHandle(s->worker); s->worker = NULL; }
        s->is_scanning = false;
        SendMessageW(s->c_progress, PBM_SETMARQUEE, FALSE, 0);

        if (s->pending_scan.was_cancelled) {
            dl_scan_result_free(&s->pending_scan);
            s->progress_text[0] = L'\0';
            layout_controls(s);
        } else {
            free_scan_ui_state(s);
            s->scan = s->pending_scan;
            memset(&s->pending_scan, 0, sizeof(s->pending_scan));
            s->has_scan = true;
            s->review_filter = RF_ALL;
            s->selected_row = 0;
            s->scroll_y = 0;
            init_scan_check_state(s);
            s->stage = STAGE_REVIEW;
            layout_controls(s);
            SetFocus(s->hwnd_list);
        }
        return 0;
    }
    case WM_APP_MOVE_DONE: {
        if (s->worker) { WaitForSingleObject(s->worker, INFINITE); CloseHandle(s->worker); s->worker = NULL; }
        s->is_moving = false;
        free(s->pending_move_items);
        s->pending_move_items = NULL;
        s->pending_move_count = 0;

        wchar_t msz[32], mcnt[32], done_msg[420];
        dl_format_bytes(s->pending_move.moved_bytes, msz, 32);
        dl_format_count(s->pending_move.moved_count, mcnt, 32);
        const wchar_t *popup_title = s->cfg.use_recycle_bin
            ? L"DiskLight \x2014 Sent to Recycle Bin"
            : L"DiskLight \x2014 Moved to Quarantine";
        if (s->cfg.use_recycle_bin) {
            if (s->pending_move.skipped_count > 0) {
                swprintf(done_msg, 420,
                         L"Sent %ls file(s) (%ls) to Windows Recycle Bin.\n"
                         L"Skipped %llu file(s) that were in use, protected, or missing.",
                         mcnt, msz, (unsigned long long)s->pending_move.skipped_count);
            } else {
                swprintf(done_msg, 420,
                         L"Sent %ls file(s) (%ls) to Windows Recycle Bin.", mcnt, msz);
            }
        } else {
            if (s->pending_move.skipped_count > 0) {
                swprintf(done_msg, 420,
                         L"Moved %ls file(s) (%ls) to Quarantine.\n"
                         L"Skipped %llu file(s) that were in use, protected, or missing.\n\n"
                         L"Space freed so far: 0 GB \x2014 files stay plain and restorable "
                         L"until you delete them inside Quarantine.",
                         mcnt, msz, (unsigned long long)s->pending_move.skipped_count);
            } else {
                swprintf(done_msg, 420,
                         L"Moved %ls file(s) (%ls) to Quarantine.\n\n"
                         L"Space freed so far: 0 GB \x2014 files stay plain and restorable "
                         L"until you delete them inside Quarantine.", mcnt, msz);
            }
        }
        dl_q_move_result_free(&s->pending_move);
        MessageBoxW(hwnd, done_msg, popup_title, MB_OK | MB_ICONINFORMATION);

        refresh_drives_and_quarantine(s);
        free_scan_ui_state(s);
        s->selected_row = 0;
        s->scroll_y = 0;
        s->stage = s->cfg.use_recycle_bin ? STAGE_LAUNCH : STAGE_QUARANTINE;
        layout_controls(s);
        return 0;
    }
    case WM_COMMAND: {
        int id = LOWORD(wp);
        int code = HIWORD(wp);

        if (id == IDC_EDIT_FILTER && code == EN_CHANGE) {
            GetWindowTextW(s->c_edit_filter, s->filter_text, 128);
            trim_wstr(s->filter_text);
            s->scroll_y = 0;
            rebuild_display_rows(s);
            update_dynamic_labels(s);
            InvalidateRect(s->hwnd_list, NULL, FALSE);
            InvalidateRect(hwnd, &s->rc_inspector, FALSE);
            return 0;
        }
        if (id == IDC_COMBO_Q_GROUP && code == CBN_SELCHANGE) {
            int sel = (int)SendMessageW(s->c_combo_q_group, CB_GETCURSEL, 0, 0);
            s->q_group_by = (sel == 1) ? DL_QGROUP_SESSION :
                            (sel == 2) ? DL_QGROUP_OLDEST : DL_QGROUP_CATEGORY;
            rebuild_q_groups(s);
            rebuild_display_rows(s);
            return 0;
        }
        if (id == IDC_COMBO_Q_AUTO && code == CBN_SELCHANGE) {
            int sel = (int)SendMessageW(s->c_combo_q_auto, CB_GETCURSEL, 0, 0);
            s->cfg.auto_empty_days = (sel == 1) ? 7u : (sel == 2) ? 30u : (sel == 3) ? 90u : 0u;
            dl_config_save(&s->cfg);
            return 0;
        }

        switch (id) {
        case IDC_BTN_ADMIN:     restart_as_admin(s); break;
        case IDC_BTN_SETTINGS:  open_settings_modal(s); break;
        case IDC_BTN_Q:
        case IDC_BTN_BANNER_OPEN_Q:
            if (!s->is_scanning && !s->is_moving) {
                refresh_drives_and_quarantine(s);
                s->stage = STAGE_QUARANTINE;
                s->selected_row = 0;
                s->scroll_y = 0;
                layout_controls(s);
            }
            break;
        case IDC_BTN_BANNER_RECHECK:
        case IDC_BTN_INS_RECHECK: {
            uint32_t prev = s->running_mask;
            s->running_mask = dl_detect_running_apps();
            s->recheck_still_running = (s->running_mask != DL_APP_NONE && s->running_mask == prev);
            if (s->stage == STAGE_REVIEW) start_scan(s);
            else {
                layout_controls(s);
                InvalidateRect(hwnd, NULL, FALSE);
            }
            break;
        }
        case IDC_RADIO_LIGHT:  s->mode = DL_MODE_LIGHT;  layout_controls(s); break;
        case IDC_RADIO_DEEP:   s->mode = DL_MODE_DEEP;   layout_controls(s); break;
        case IDC_RADIO_CUSTOM: s->mode = DL_MODE_CUSTOM; layout_controls(s); break;
        case IDC_CHK_C_TEMP:
        case IDC_CHK_C_CACHES:
        case IDC_CHK_C_DUMPS:
        case IDC_CHK_C_INSTALLERS:
        case IDC_CHK_C_LARGE:
        case IDC_CHK_C_INFO:
        case IDC_CHK_C_DUPS: {
            uint32_t m = 0;
            if (IsDlgButtonChecked(hwnd, IDC_CHK_C_TEMP) == BST_CHECKED)       m |= DL_CUSTOM_TEMP;
            if (IsDlgButtonChecked(hwnd, IDC_CHK_C_CACHES) == BST_CHECKED)     m |= DL_CUSTOM_CACHES;
            if (IsDlgButtonChecked(hwnd, IDC_CHK_C_DUMPS) == BST_CHECKED)      m |= DL_CUSTOM_DUMPS;
            if (IsDlgButtonChecked(hwnd, IDC_CHK_C_INSTALLERS) == BST_CHECKED) m |= DL_CUSTOM_INSTALLERS;
            if (IsDlgButtonChecked(hwnd, IDC_CHK_C_LARGE) == BST_CHECKED)      m |= DL_CUSTOM_LARGE_OLD;
            if (IsDlgButtonChecked(hwnd, IDC_CHK_C_INFO) == BST_CHECKED)       m |= DL_CUSTOM_INFO_ROWS;
            if (IsDlgButtonChecked(hwnd, IDC_CHK_C_DUPS) == BST_CHECKED)       m |= DL_CUSTOM_DUPLICATES;
            s->custom_mask = m;
            update_dynamic_labels(s);
            break;
        }
        case IDC_BTN_START_SCAN:  start_scan(s); break;
        case IDC_BTN_CANCEL_SCAN: InterlockedExchange(&s->cancel_flag, 1); break;
        case IDC_PILL_ALL:     s->review_filter = RF_ALL;     s->scroll_y = 0; rebuild_display_rows(s); update_dynamic_labels(s); break;
        case IDC_PILL_SAFE:    s->review_filter = RF_SAFE;    s->scroll_y = 0; rebuild_display_rows(s); update_dynamic_labels(s); break;
        case IDC_PILL_CHECK:   s->review_filter = RF_CHECK;   s->scroll_y = 0; rebuild_display_rows(s); update_dynamic_labels(s); break;
        case IDC_PILL_INFO:    s->review_filter = RF_INFO;    s->scroll_y = 0; rebuild_display_rows(s); update_dynamic_labels(s); break;
        case IDC_PILL_SKIPPED: s->review_filter = RF_SKIPPED; s->scroll_y = 0; rebuild_display_rows(s); update_dynamic_labels(s); break;
        case IDC_BTN_SEL_SAFE:
            for (size_t i = 0; i < s->scan.groups_len; i++) {
                const DL_ScanGroup *g = &s->scan.groups[i];
                if (!g->is_info_only && g->risk != DL_RISK_IN_USE && s->file_checked[i]) {
                    bool chk = (g->risk == DL_RISK_SAFE);
                    for (size_t j = 0; j < g->files_len; j++) s->file_checked[i][j] = chk;
                }
            }
            update_dynamic_labels(s);
            InvalidateRect(s->hwnd_list, NULL, FALSE);
            InvalidateRect(hwnd, &s->rc_status_bar, FALSE);
            break;
        case IDC_BTN_SEL_NONE:
            for (size_t i = 0; i < s->scan.groups_len; i++) {
                if (s->file_checked && s->file_checked[i]) {
                    for (size_t j = 0; j < s->scan.groups[i].files_len; j++) s->file_checked[i][j] = false;
                }
            }
            update_dynamic_labels(s);
            InvalidateRect(s->hwnd_list, NULL, FALSE);
            InvalidateRect(hwnd, &s->rc_status_bar, FALSE);
            break;
        case IDC_BTN_BACK_MODES:
        case IDC_BTN_Q_BACK_SCAN:
            s->stage = s->has_scan && id == IDC_BTN_Q_BACK_SCAN ? STAGE_REVIEW : STAGE_LAUNCH;
            s->running_mask = dl_detect_running_apps();
            layout_controls(s);
            break;
        case IDC_BTN_PREVIEW:   show_preview_dialog(s); break;
        case IDC_BTN_MOVE:      start_move_selected(s); break;
        case IDC_BTN_Q_RESTORE: handle_restore_selected(s); break;
        case IDC_BTN_Q_DELETE:  handle_delete_selected(s, false); break;
        case IDC_BTN_Q_EMPTY_ALL: handle_delete_selected(s, true); break;
        case IDC_BTN_INS_OPEN:
        case IDM_CTX_OPEN:
            if (s->selected_row >= 0 && s->selected_row < (int)s->rows_len &&
                !s->rows[s->selected_row].is_more_notice) {
                const DisplayRow *r = &s->rows[s->selected_row];
                if (!r->is_quarantine) {
                    const DL_ScanGroup *g = &s->scan.groups[r->group_idx];
                    open_in_explorer(r->is_group ? g->source_folder : g->files[r->file_idx].path);
                } else {
                    const QGroupView *gv = &s->q_groups[r->group_idx];
                    const DL_QEntry *e = r->is_group ? &s->qlist.items[gv->item_indices[0]]
                                                     : &s->qlist.items[r->file_idx];
                    open_in_explorer(e->quarantined_path);
                }
            }
            break;
        case IDC_BTN_INS_COPY_CMD:
        case IDM_CTX_COPY_CMD:
            if (s->selected_row >= 0 && s->selected_row < (int)s->rows_len &&
                !s->rows[s->selected_row].is_quarantine) {
                const DL_ScanGroup *g = &s->scan.groups[s->rows[s->selected_row].group_idx];
                if (g->copy_command) {
                    copy_text_to_clipboard(hwnd, g->copy_command);
                    MessageBoxW(hwnd, g->copy_command, L"Copied command to clipboard", MB_OK | MB_ICONINFORMATION);
                }
            }
            break;
        case IDM_CTX_COPY_PATH:
            if (s->selected_row >= 0 && s->selected_row < (int)s->rows_len) {
                const DisplayRow *r = &s->rows[s->selected_row];
                if (!r->is_quarantine) {
                    const DL_ScanGroup *g = &s->scan.groups[r->group_idx];
                    copy_text_to_clipboard(hwnd, r->is_group ? g->source_folder : g->files[r->file_idx].path);
                } else {
                    const QGroupView *gv = &s->q_groups[r->group_idx];
                    const DL_QEntry *e = r->is_group ? &s->qlist.items[gv->item_indices[0]]
                                                     : &s->qlist.items[r->file_idx];
                    copy_text_to_clipboard(hwnd, e->original_path);
                }
            }
            break;
        case IDM_CTX_EXCLUDE:
            if (s->selected_row >= 0 && s->selected_row < (int)s->rows_len &&
                !s->rows[s->selected_row].is_quarantine) {
                const DisplayRow *r = &s->rows[s->selected_row];
                const DL_ScanGroup *g = &s->scan.groups[r->group_idx];
                if (g->source_folder && dl_config_add_exclude(&s->cfg, g->source_folder)) {
                    dl_config_save(&s->cfg);
                    MessageBoxW(hwnd, g->source_folder, L"Folder excluded from future scans", MB_OK | MB_ICONINFORMATION);
                }
            }
            break;
        case IDM_CTX_RESTORE:
            if (s->selected_row >= 0 && s->selected_row < (int)s->rows_len &&
                s->rows[s->selected_row].is_quarantine &&
                !s->rows[s->selected_row].is_more_notice) {
                const DisplayRow *r = &s->rows[s->selected_row];
                if (r->is_group) {
                    const QGroupView *gv = &s->q_groups[r->group_idx];
                    restore_indices_with_notice(s, gv->item_indices, gv->len);
                } else {
                    restore_indices_with_notice(s, &r->file_idx, 1);
                }
            }
            break;
        }
        return 0;
    }
    case WM_CLOSE:
        if (s->is_moving) {
            MessageBoxW(hwnd,
                        L"DiskLight is currently finishing moving files and saving the Undo manifest.\nPlease wait a moment before closing.",
                        L"DiskLight", MB_OK | MB_ICONINFORMATION);
            return 0;
        }
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        if (s->is_scanning || s->is_moving) {
            InterlockedExchange(&s->cancel_flag, 1);
            if (s->worker) { WaitForSingleObject(s->worker, INFINITE); CloseHandle(s->worker); s->worker = NULL; }
        }
        DeleteObject(s->font_ui);
        DeleteObject(s->font_bold);
        DeleteObject(s->font_title);
        DeleteObject(s->font_small);
        DeleteObject(s->br_white);
        DeleteObject(s->br_strip);
        DeleteObject(s->br_accent);
        DeleteObject(s->br_amber_hatch);
        DeleteObject(s->br_amber_bg);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

int dl_ui_run(HINSTANCE hInstance, int nCmdShow) {
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_STANDARD_CLASSES | ICC_PROGRESS_CLASS };
    InitCommonControlsEx(&icc);

    AppState app;
    memset(&app, 0, sizeof(app));
    app.hinst = hInstance;
    app.mode = DL_MODE_LIGHT;
    app.custom_mask = 0; /* Custom starts with everything unselected */
    app.is_elevated = dl_is_elevated();
    app.running_mask = dl_detect_running_apps();
    app.hover_row = -1;
    app.selected_row = -1;
    g_app = &app;

    dl_config_load(&app.cfg);
    refresh_drives_and_quarantine(&app);

    /* Optional startup auto-delete check — strictly NO-OP when auto_empty_days == 0 (default "Never"). */
    if (app.cfg.auto_empty_days > 0) {
        wchar_t roots_buf[DL_MAX_DRIVES][MAX_PATH * 2];
        const wchar_t *root_ptrs[DL_MAX_DRIVES];
        size_t rc = 0;
        gather_q_roots(&app, roots_buf, root_ptrs, &rc);
        DL_QDeleteResult pr;
        if (dl_quarantine_prune_older_than(root_ptrs, rc, app.cfg.auto_empty_days,
                                           dl_unix_now_sec(), &pr) && pr.deleted_count > 0) {
            refresh_drives_and_quarantine(&app);
        }
    }

    HICON hico = LoadIconW(hInstance, MAKEINTRESOURCEW(IDI_DISKLIGHT_ICON));

    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof(wc));
    wc.cbSize        = sizeof(wc);
    wc.lpfnWndProc   = main_wnd_proc;
    wc.hInstance     = hInstance;
    wc.hCursor       = LoadCursorW(NULL, IDC_ARROW);
    wc.hIcon         = hico;
    wc.hIconSm       = hico;
    wc.lpszClassName = kMainClass;
    RegisterClassExW(&wc);

    WNDCLASSEXW lc;
    memset(&lc, 0, sizeof(lc));
    lc.cbSize        = sizeof(lc);
    lc.style         = CS_DBLCLKS;
    lc.lpfnWndProc   = list_wnd_proc;
    lc.hInstance     = hInstance;
    lc.hCursor       = LoadCursorW(NULL, IDC_ARROW);
    lc.lpszClassName = kListClass;
    RegisterClassExW(&lc);

    WNDCLASSEXW sc;
    memset(&sc, 0, sizeof(sc));
    sc.cbSize        = sizeof(sc);
    sc.lpfnWndProc   = settings_wnd_proc;
    sc.hInstance     = hInstance;
    sc.hCursor       = LoadCursorW(NULL, IDC_ARROW);
    sc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    sc.lpszClassName = kSetClass;
    RegisterClassExW(&sc);

    HWND hwnd = CreateWindowExW(0, kMainClass, L"DiskLight (beta)",
                                WS_OVERLAPPEDWINDOW,
                                CW_USEDEFAULT, CW_USEDEFAULT, 1020, 660,
                                NULL, NULL, hInstance, NULL);
    if (!hwnd) return 1;

    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        if (g_set_hwnd && IsDialogMessageW(g_set_hwnd, &msg)) {
            continue;
        }
        /* Global keyboard shortcuts */
        if (msg.message == WM_KEYDOWN) {
            bool ctrl = (GetKeyState(VK_CONTROL) & 0x8000) != 0;
            if (ctrl && (msg.wParam == 'F' || msg.wParam == 'f') && app.stage == STAGE_REVIEW) {
                SetFocus(app.c_edit_filter);
                SendMessageW(app.c_edit_filter, EM_SETSEL, 0, -1);
                continue;
            } else if (msg.wParam == VK_F5 && !app.is_scanning && !app.is_moving) {
                start_scan(&app);
                continue;
            } else if (ctrl && (msg.wParam == 'Z' || msg.wParam == 'z') &&
                       GetFocus() != app.c_edit_filter && app.qlist.len > 0) {
                DL_QRestoreResult rr;
                dl_quarantine_restore_last_batch(&app.qlist, &rr);
                if (rr.restored_count > 0) {
                    wchar_t zmsg[160];
                    swprintf(zmsg, 160, L"Restored last batch (%llu file(s)).", (unsigned long long)rr.restored_count);
                    MessageBoxW(app.hwnd, zmsg, L"DiskLight — Undo", MB_OK | MB_ICONINFORMATION);
                    refresh_drives_and_quarantine(&app);
                    layout_controls(&app);
                }
                continue;
            } else if (msg.wParam == VK_ESCAPE) {
                if (app.is_scanning) {
                    InterlockedExchange(&app.cancel_flag, 1);
                    continue;
                } else if (app.stage == STAGE_REVIEW && app.filter_text[0] != L'\0') {
                    SetWindowTextW(app.c_edit_filter, L"");
                    continue;
                }
            }
        }
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    free_scan_ui_state(&app);
    free_q_groups(&app);
    dl_q_list_free(&app.qlist);
    free(app.q_checked);
    free(app.rows);
    dl_config_free(&app.cfg);
    g_app = NULL;
    return (int)msg.wParam;
}
