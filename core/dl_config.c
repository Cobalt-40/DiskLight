#include "dl_config.h"
#include "dl_format.h"
#include "dl_safety.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static wchar_t *dup_w(const wchar_t *s) {
    if (!s) return NULL;
    size_t n = wcslen(s);
    wchar_t *p = (wchar_t *)malloc((n + 1) * sizeof(wchar_t));
    if (!p) return NULL;
    wmemcpy(p, s, n + 1);
    return p;
}

static bool get_exe_dir(wchar_t *out, size_t cap) {
    DWORD n = GetModuleFileNameW(NULL, out, (DWORD)cap);
    if (n == 0 || n >= cap) {
        out[0] = L'\0';
        return false;
    }
    wchar_t *sep = wcsrchr(out, L'\\');
    if (sep) {
        *sep = L'\0';
    }
    return true;
}

static void init_defaults(DL_Config *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->use_recycle_bin    = false;
    cfg->auto_empty_days    = 0; /* Never by default */
    cfg->old_installer_days = DL_DEFAULT_OLD_INSTALLER_DAYS;
    cfg->large_file_mb      = 100u;
    cfg->large_file_days    = DL_DEFAULT_LARGE_FILE_DAYS;
    cfg->warn_quarantine_gb = 5u;
}

bool dl_config_add_exclude(DL_Config *cfg, const wchar_t *dir_path) {
    if (!cfg || !dir_path || dir_path[0] == L'\0') {
        return false;
    }
    wchar_t canon[4096];
    if (!dl_path_canonicalize_w(dir_path, canon, 4096)) {
        return false;
    }
    for (size_t i = 0; i < cfg->exclude_len; i++) {
        if (CompareStringOrdinal(cfg->exclude_dirs[i], -1, canon, -1, TRUE) == CSTR_EQUAL) {
            return false;
        }
    }
    if (cfg->exclude_len == cfg->exclude_cap) {
        size_t new_cap = (cfg->exclude_cap == 0) ? 8 : (cfg->exclude_cap * 2);
        wchar_t **nb = (wchar_t **)realloc(cfg->exclude_dirs, new_cap * sizeof(wchar_t *));
        if (!nb) {
            return false;
        }
        cfg->exclude_dirs = nb;
        cfg->exclude_cap = new_cap;
    }
    cfg->exclude_dirs[cfg->exclude_len++] = dup_w(canon);
    return true;
}

void dl_config_remove_exclude(DL_Config *cfg, size_t index) {
    if (!cfg || index >= cfg->exclude_len) {
        return;
    }
    free(cfg->exclude_dirs[index]);
    for (size_t i = index; i + 1 < cfg->exclude_len; i++) {
        cfg->exclude_dirs[i] = cfg->exclude_dirs[i + 1];
    }
    cfg->exclude_len--;
}

void dl_config_free(DL_Config *cfg) {
    if (!cfg) return;
    for (size_t i = 0; i < cfg->exclude_len; i++) {
        free(cfg->exclude_dirs[i]);
    }
    free(cfg->exclude_dirs);
    memset(cfg, 0, sizeof(*cfg));
}

static wchar_t *utf8_to_wide(const char *s) {
    int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, NULL, 0);
    if (n <= 0) return dup_w(L"");
    wchar_t *w = (wchar_t *)malloc((size_t)n * sizeof(wchar_t));
    if (!w) return NULL;
    MultiByteToWideChar(CP_UTF8, 0, s, -1, w, n);
    return w;
}

static char *wide_to_utf8(const wchar_t *w) {
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    if (n <= 0) return NULL;
    char *s = (char *)malloc((size_t)n);
    if (!s) return NULL;
    WideCharToMultiByte(CP_UTF8, 0, w, -1, s, n, NULL, NULL);
    return s;
}

void dl_config_load(DL_Config *cfg) {
    init_defaults(cfg);

    wchar_t exe_dir[MAX_PATH * 2] = {0};
    get_exe_dir(exe_dir, MAX_PATH * 2);

    cfg->storage_mode = dl_detect_storage_mode_w(exe_dir);
    if (cfg->storage_mode == DL_STORAGE_PORTABLE) {
        if (!dl_dir_is_writable_w(exe_dir)) {
            cfg->storage_readonly_warning = true;
            /* Fall back safely to %LOCALAPPDATA%\DiskLight if portable folder is read-only. */
            cfg->storage_mode = DL_STORAGE_STANDARD;
        } else {
            dl_wcs_copy(cfg->data_dir, MAX_PATH * 2, exe_dir);
            dl_wcs_copy(cfg->ini_path, MAX_PATH * 2, exe_dir);
            dl_wcs_append(cfg->ini_path, MAX_PATH * 2, L"\\DiskLight.ini");
        }
    }

    if (cfg->storage_mode == DL_STORAGE_STANDARD) {
        wchar_t la[MAX_PATH] = {0};
        DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", la, MAX_PATH);
        if (n > 0 && n < MAX_PATH) {
            dl_wcs_copy(cfg->data_dir, MAX_PATH * 2, la);
            dl_wcs_append(cfg->data_dir, MAX_PATH * 2, L"\\DiskLight");
        } else {
            dl_wcs_copy(cfg->data_dir, MAX_PATH * 2, exe_dir);
        }
        CreateDirectoryW(cfg->data_dir, NULL);
        dl_wcs_copy(cfg->ini_path, MAX_PATH * 2, cfg->data_dir);
        dl_wcs_append(cfg->ini_path, MAX_PATH * 2, L"\\DiskLight.ini");
    }

    HANDLE h = CreateFileW(cfg->ini_path, GENERIC_READ, FILE_SHARE_READ, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        return;
    }
    LARGE_INTEGER fsz;
    if (!GetFileSizeEx(h, &fsz) || fsz.QuadPart <= 0 || fsz.QuadPart > 1024 * 1024) {
        CloseHandle(h);
        return;
    }
    char *buf = (char *)malloc((size_t)fsz.QuadPart + 1);
    if (!buf) {
        CloseHandle(h);
        return;
    }
    DWORD read = 0;
    BOOL ok = ReadFile(h, buf, (DWORD)fsz.QuadPart, &read, NULL);
    CloseHandle(h);
    if (!ok) {
        free(buf);
        return;
    }
    buf[read] = '\0';

    char *line = buf;
    while (line && *line != '\0') {
        char *eol = line;
        while (*eol != '\0' && *eol != '\r' && *eol != '\n') eol++;
        char saved = *eol;
        *eol = '\0';

        if (line[0] != '\0' && line[0] != '#' && line[0] != ';') {
            char *eq = strchr(line, '=');
            if (eq) {
                *eq = '\0';
                const char *key = line;
                const char *val = eq + 1;
                if (strcmp(key, "use_recycle_bin") == 0) {
                    cfg->use_recycle_bin = (atoi(val) != 0);
                } else if (strcmp(key, "auto_empty_days") == 0) {
                    int v = atoi(val);
                    cfg->auto_empty_days = (v >= 0 && v <= 3650) ? (uint32_t)v : 0u;
                } else if (strcmp(key, "old_installer_days") == 0) {
                    int v = atoi(val);
                    if (v >= 1 && v <= 3650) cfg->old_installer_days = (uint32_t)v;
                } else if (strcmp(key, "large_file_mb") == 0) {
                    int v = atoi(val);
                    if (v >= 1 && v <= 1048576) cfg->large_file_mb = (uint32_t)v;
                } else if (strcmp(key, "large_file_days") == 0) {
                    int v = atoi(val);
                    if (v >= 0 && v <= 3650) cfg->large_file_days = (uint32_t)v;
                } else if (strcmp(key, "warn_quarantine_gb") == 0) {
                    int v = atoi(val);
                    if (v >= 1 && v <= 1024) cfg->warn_quarantine_gb = (uint32_t)v;
                } else if (strcmp(key, "exclude") == 0 && val[0] != '\0') {
                    wchar_t *wp = utf8_to_wide(val);
                    if (wp) {
                        dl_config_add_exclude(cfg, wp);
                        free(wp);
                    }
                }
            }
        }

        if (saved == '\0') break;
        line = eol + 1;
        while (*line == '\r' || *line == '\n') line++;
    }
    free(buf);
}

bool dl_config_save(const DL_Config *cfg) {
    if (!cfg || cfg->ini_path[0] == L'\0') {
        return false;
    }
    CreateDirectoryW(cfg->data_dir, NULL);

    wchar_t tmp[MAX_PATH * 2 + 8];
    if (!dl_wcs_copy(tmp, MAX_PATH * 2 + 8, cfg->ini_path) ||
        !dl_wcs_append(tmp, MAX_PATH * 2 + 8, L".tmp")) {
        return false;
    }
    HANDLE h = CreateFileW(tmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }

    char head[512];
    int n = snprintf(head, sizeof(head),
                     "# DiskLight configuration (UTF-8)\r\n"
                     "use_recycle_bin=%d\r\n"
                     "auto_empty_days=%u\r\n"
                     "old_installer_days=%u\r\n"
                     "large_file_mb=%u\r\n"
                     "large_file_days=%u\r\n"
                     "warn_quarantine_gb=%u\r\n",
                     cfg->use_recycle_bin ? 1 : 0,
                     cfg->auto_empty_days,
                     cfg->old_installer_days,
                     cfg->large_file_mb,
                     cfg->large_file_days,
                     cfg->warn_quarantine_gb);
    DWORD written = 0;
    bool ok = (n > 0 && WriteFile(h, head, (DWORD)n, &written, NULL) != 0);

    for (size_t i = 0; ok && i < cfg->exclude_len; i++) {
        char *u = wide_to_utf8(cfg->exclude_dirs[i]);
        if (!u) {
            ok = false;
            break;
        }
        size_t lcap = strlen(u) + 16;
        char *line = (char *)malloc(lcap);
        if (!line) {
            free(u);
            ok = false;
            break;
        }
        int ln = snprintf(line, lcap, "exclude=%s\r\n", u);
        ok = (ln > 0 && WriteFile(h, line, (DWORD)ln, &written, NULL) != 0);
        free(line);
        free(u);
    }

    if (ok) ok = FlushFileBuffers(h) != 0;
    CloseHandle(h);
    if (!ok) {
        DeleteFileW(tmp);
        return false;
    }
    if (!MoveFileExW(tmp, cfg->ini_path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(tmp);
        return false;
    }
    return true;
}
