#ifndef DISKLIGHT_SAFETY_H
#define DISKLIGHT_SAFETY_H

/*
 * Path canonicalization, long-path helpers, portable-mode detection,
 * and the HARD DENY-LIST enforced inside the move engine itself.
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

/* Maximum path length DiskLight handles comfortably (Windows extended limit ~32767). */
#define DL_MAX_PATH_LEN 32768

/* Context injected into the safety checker (defaults to live OS env when NULL).
 * Making this explicit keeps unit tests 100% deterministic and side-effect-free. */
typedef struct DL_SafetyContext {
    const wchar_t *windows_dir;        /* e.g. L"C:\\Windows" */
    const wchar_t *program_files;      /* e.g. L"C:\\Program Files" */
    const wchar_t *program_files_x86;  /* e.g. L"C:\\Program Files (x86)" */
    const wchar_t *program_data;       /* e.g. L"C:\\ProgramData" */
    const wchar_t *users_root;         /* e.g. L"C:\\Users" */
    const wchar_t *current_user_dir;   /* e.g. L"C:\\Users\\Alice" */
    const wchar_t *onedrive_dir;       /* optional, e.g. L"C:\\Users\\Alice\\OneDrive" */
    const wchar_t *onedrive_comm_dir;  /* optional OneDriveCommercial */
    bool           allow_admin_sys_caches; /* ONLY enables children of Windows\Temp, SoftwareDistribution\Download, Windows\Minidump */
} DL_SafetyContext;

/* Populate a DL_SafetyContext from current Windows environment variables.
 * Backing strings must live in caller-provided buffers (each size `buf_cap`). */
void dl_safety_init_live_context(DL_SafetyContext *ctx,
                                 wchar_t *win_buf,
                                 wchar_t *pf_buf,
                                 wchar_t *pfx86_buf,
                                 wchar_t *pd_buf,
                                 wchar_t *users_buf,
                                 wchar_t *cur_user_buf,
                                 wchar_t *od_buf,
                                 wchar_t *odc_buf,
                                 size_t buf_cap);

/* Canonicalize a local Windows path:
 *  - resolves "." and ".." via GetFullPathNameW
 *  - converts "/" to "\"
 *  - strips leading "\\?\" prefix for clean logical comparison
 *  - strips trailing "\" unless path is a drive root (e.g. "C:\")
 * Rejects empty, UNC ("\\server\share"), and device paths ("\\.\...").
 * Returns true on success. */
bool dl_path_canonicalize_w(const wchar_t *raw_path,
                            wchar_t *out, size_t out_cap);

/* Convert a canonical local drive path (e.g. "C:\foo\bar") into an extended
 * long-path string ("\\?\C:\foo\bar") for Win32 file APIs.
 * Passes through paths that already start with "\\?\".
 * Rejects UNC / device / malformed paths. Returns true on success. */
bool dl_path_to_extended_w(const wchar_t *path,
                           wchar_t *out, size_t out_cap);

/* Return true if `path` is exactly `root` or strictly inside `root`
 * on a path-segment boundary (so "C:\WindowsTemp" does NOT match "C:\Windows").
 * Case-insensitive using Win32 CompareStringOrdinal. */
bool dl_path_is_same_or_under(const wchar_t *path, const wchar_t *root);

/* Return true if `path` is strictly inside `root` (NOT equal to `root`). */
bool dl_path_is_strictly_under(const wchar_t *path, const wchar_t *root);

/* Check whether a candidate path is safe to move to Quarantine.
 * Enforces the hard deny-list regardless of what any scanner passed in.
 * If `ctx` is NULL, live environment paths are queried automatically.
 * Returns DL_SAFE_OK if permitted, or a specific DL_SAFE_DENY_* code. */
DL_SafetyVerdict dl_safety_check_move_path_w(const wchar_t *raw_path,
                                             const DL_SafetyContext *ctx);

/* Plain-English explanation string for a DL_SafetyVerdict (from strings_en.h). */
const wchar_t *dl_safety_verdict_text(DL_SafetyVerdict verdict);

/* Detect portable mode (marker file `portable.txt` or `DiskLight.ini` beside exe).
 * Returns DL_STORAGE_PORTABLE if marker exists, else DL_STORAGE_STANDARD. */
DL_StorageMode dl_detect_storage_mode_w(const wchar_t *exe_dir);

/* Check if a directory can be written to by creating & removing a tiny probe file. */
bool dl_dir_is_writable_w(const wchar_t *dir_path);

#endif /* DISKLIGHT_SAFETY_H */
