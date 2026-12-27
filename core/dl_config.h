#ifndef DISKLIGHT_CONFIG_H
#define DISKLIGHT_CONFIG_H

/*
 * Lightweight UTF-8 INI configuration & portable-mode manager.
 * Pure C11/C17 + kernel32/shell32 — NO UI code.
 */

#include "dl_types.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

typedef struct DL_Config {
    DL_StorageMode storage_mode;
    bool           storage_readonly_warning; /* true if portable folder isn't writable */
    wchar_t        data_dir[MAX_PATH * 2];   /* %LOCALAPPDATA%\DiskLight or <exe_dir>\DiskLightData */
    wchar_t        ini_path[MAX_PATH * 2];
    bool           use_recycle_bin;          /* false = DiskLight Quarantine (default) */
    uint32_t       auto_empty_days;          /* 0 = Never (default), else 7/30/90 etc. */
    uint32_t       old_installer_days;       /* default 30 */
    uint32_t       large_file_mb;            /* default 100 */
    uint32_t       large_file_days;          /* default 90 */
    uint32_t       warn_quarantine_gb;       /* default 5 */
    wchar_t      **exclude_dirs;
    size_t         exclude_len;
    size_t         exclude_cap;
} DL_Config;

/* Initialize defaults, detect portable mode, resolve paths, and load DiskLight.ini if present. */
void dl_config_load(DL_Config *cfg);

/* Atomically save DiskLight.ini (write .tmp -> FlushFileBuffers -> MoveFileExW). */
bool dl_config_save(const DL_Config *cfg);

/* Add an excluded folder path (case-insensitive dedup). Returns true if added. */
bool dl_config_add_exclude(DL_Config *cfg, const wchar_t *dir_path);

/* Remove excluded folder at index. */
void dl_config_remove_exclude(DL_Config *cfg, size_t index);

/* Free dynamic memory owned by DL_Config. */
void dl_config_free(DL_Config *cfg);

#endif /* DISKLIGHT_CONFIG_H */
