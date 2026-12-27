#include "dl_types.h"
#include "dl_format.h"
#include "dl_safety.h"
#include "dl_system.h"
#include "dl_scanner.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>

static int g_passed = 0;
static int g_failed = 0;

static void check_true(const char *name, bool cond) {
    if (cond) {
        g_passed++;
    } else {
        g_failed++;
        printf("FAIL: %s\n", name);
    }
}

static bool make_dir_p(const wchar_t *path) {
    return CreateDirectoryW(path, NULL) || GetLastError() == ERROR_ALREADY_EXISTS;
}

static bool write_dummy_file(const wchar_t *path, size_t size_bytes, uint64_t age_days) {
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    if (size_bytes > 0) {
        BYTE *buf = (BYTE *)calloc(1, size_bytes);
        if (!buf) {
            CloseHandle(h);
            return false;
        }
        DWORD written = 0;
        WriteFile(h, buf, (DWORD)size_bytes, &written, NULL);
        free(buf);
    }
    if (age_days > 0) {
        FILETIME now;
        GetSystemTimeAsFileTime(&now);
        uint64_t v = (((uint64_t)now.dwHighDateTime << 32) | now.dwLowDateTime);
        const uint64_t kDay = 86400ULL * 10000000ULL;
        v -= (age_days * kDay + (kDay / 2)); /* add half-day margin to avoid boundary flakiness */
        FILETIME old_ft;
        old_ft.dwLowDateTime  = (DWORD)(v & 0xFFFFFFFFULL);
        old_ft.dwHighDateTime = (DWORD)(v >> 32);
        SetFileTime(h, &old_ft, &old_ft, &old_ft);
    }
    CloseHandle(h);
    return true;
}

static void delete_tree(const wchar_t *dir) {
    wchar_t pat[MAX_PATH * 2];
    if (!dl_wcs_copy(pat, MAX_PATH * 2, dir) || !dl_wcs_append(pat, MAX_PATH * 2, L"\\*")) {
        return;
    }
    WIN32_FIND_DATAW ffd;
    HANDLE h = FindFirstFileW(pat, &ffd);
    if (h == INVALID_HANDLE_VALUE) {
        RemoveDirectoryW(dir);
        return;
    }
    do {
        if (wcscmp(ffd.cFileName, L".") == 0 || wcscmp(ffd.cFileName, L"..") == 0) {
            continue;
        }
        wchar_t child[MAX_PATH * 2];
        dl_wcs_copy(child, MAX_PATH * 2, dir);
        dl_wcs_append(child, MAX_PATH * 2, L"\\");
        dl_wcs_append(child, MAX_PATH * 2, ffd.cFileName);
        if (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (ffd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
                RemoveDirectoryW(child);
            } else {
                delete_tree(child);
            }
        } else {
            SetFileAttributesW(child, FILE_ATTRIBUTE_NORMAL);
            DeleteFileW(child);
        }
    } while (FindNextFileW(h, &ffd));
    FindClose(h);
    RemoveDirectoryW(dir);
}

static bool group_contains_substr(const DL_ScanGroup *g, const wchar_t *needle) {
    for (size_t i = 0; i < g->files_len; i++) {
        if (wcsstr(g->files[i].path, needle) != NULL) {
            return true;
        }
    }
    return false;
}

static void free_group_files(DL_ScanGroup *g) {
    for (size_t i = 0; i < g->files_len; i++) {
        free(g->files[i].path);
    }
    free(g->files);
    memset(g, 0, sizeof(*g));
}

static void test_drives_and_apps(void) {
    DL_DriveInfo drives[DL_MAX_DRIVES];
    size_t n = dl_drives_enumerate(drives, DL_MAX_DRIVES);
    check_true("at least one internal fixed drive found", n >= 1);

    bool found_sys = false;
    for (size_t i = 0; i < n; i++) {
        check_true("drive total > 0", drives[i].total_bytes > 0);
        check_true("drive root ends with slash", drives[i].root[2] == L'\\');
        if (drives[i].is_system_drive) found_sys = true;
    }
    check_true("system drive flagged", found_sys);

    wchar_t apps_buf[256];
    dl_format_running_apps(DL_APP_NONE, apps_buf, 256);
    check_true("empty running apps string", apps_buf[0] == L'\0');

    dl_format_running_apps(DL_APP_CHROME | DL_APP_DISCORD | DL_APP_STEAM, apps_buf, 256);
    check_true("formatted running apps contains Chrome", wcsstr(apps_buf, L"Chrome") != NULL);
    check_true("formatted running apps contains Discord", wcsstr(apps_buf, L"Discord") != NULL);
    check_true("formatted running apps contains Steam", wcsstr(apps_buf, L"Steam") != NULL);

    /* Read-only live probe shouldn't crash. */
    (void)dl_detect_running_apps();
    (void)dl_is_elevated();
}

static void test_scanner_rules_and_safety(void) {
    wchar_t cwd[MAX_PATH];
    GetCurrentDirectoryW(MAX_PATH, cwd);
    wchar_t root[MAX_PATH * 2];
    dl_wcs_copy(root, MAX_PATH * 2, cwd);
    dl_wcs_append(root, MAX_PATH * 2, L"\\build\\scan_sandbox");
    delete_tree(root);
    check_true("sandbox root created", make_dir_p(root));

    /* Fake isolated safety context so sandbox files aren't under real Users/Windows. */
    DL_SafetyContext sctx = {0};
    sctx.windows_dir       = L"C:\\Windows";
    sctx.program_files     = L"C:\\Program Files";
    sctx.program_files_x86 = L"C:\\Program Files (x86)";
    sctx.program_data      = L"C:\\ProgramData";
    sctx.users_root        = L"C:\\Users";
    sctx.current_user_dir  = L"C:\\Users\\TestAlice";

    FILETIME now;
    GetSystemTimeAsFileTime(&now);

    /* 1. Old installers + size sorting + exclusion test */
    wchar_t dl_dir[MAX_PATH * 2], ex_dir[MAX_PATH * 2];
    dl_wcs_copy(dl_dir, MAX_PATH * 2, root); dl_wcs_append(dl_dir, MAX_PATH * 2, L"\\Downloads");
    dl_wcs_copy(ex_dir, MAX_PATH * 2, dl_dir); dl_wcs_append(ex_dir, MAX_PATH * 2, L"\\KeepMe");
    make_dir_p(dl_dir);
    make_dir_p(ex_dir);

    wchar_t f[MAX_PATH * 2];
    dl_wcs_copy(f, MAX_PATH * 2, dl_dir); dl_wcs_append(f, MAX_PATH * 2, L"\\old_small.exe");
    write_dummy_file(f, 1024, 45);
    dl_wcs_copy(f, MAX_PATH * 2, dl_dir); dl_wcs_append(f, MAX_PATH * 2, L"\\old_big.msi");
    write_dummy_file(f, 4096, 60);
    dl_wcs_copy(f, MAX_PATH * 2, dl_dir); dl_wcs_append(f, MAX_PATH * 2, L"\\new_setup.exe");
    write_dummy_file(f, 8192, 5);
    dl_wcs_copy(f, MAX_PATH * 2, dl_dir); dl_wcs_append(f, MAX_PATH * 2, L"\\old_notes.txt");
    write_dummy_file(f, 2048, 90);
    dl_wcs_copy(f, MAX_PATH * 2, ex_dir); dl_wcs_append(f, MAX_PATH * 2, L"\\excluded.exe");
    write_dummy_file(f, 5000, 90);

    DL_ScanOptions opts;
    dl_scan_options_init_defaults(&opts, DL_MODE_DEEP);
    const wchar_t *excludes[1] = { ex_dir };
    opts.exclude_dirs = excludes;
    opts.exclude_count = 1;

    const wchar_t *exts[3] = { L".exe", L".msi", L".msix" };
    DL_ScanGroup g;
    memset(&g, 0, sizeof(g));
    dl_scan_collect_dir_to_group(&g, dl_dir, exts, 3, 0, 30, &opts, &sctx, now);
    dl_scan_group_finalize(&g);

    check_true("old installers matched count == 2", g.file_count == 2);
    check_true("old installers sorted desc (4096 first)", g.files_len == 2 && g.files[0].disk_bytes == 4096);
    check_true("old installers includes old_big.msi", group_contains_substr(&g, L"old_big.msi"));
    check_true("old installers excludes new_setup.exe", !group_contains_substr(&g, L"new_setup.exe"));
    check_true("old installers excludes old_notes.txt", !group_contains_substr(&g, L"old_notes.txt"));
    check_true("old installers excludes KeepMe folder", !group_contains_substr(&g, L"excluded.exe"));
    free_group_files(&g);

    /* 2. Large old files threshold check */
    wchar_t big_dir[MAX_PATH * 2];
    dl_wcs_copy(big_dir, MAX_PATH * 2, root); dl_wcs_append(big_dir, MAX_PATH * 2, L"\\Big");
    make_dir_p(big_dir);
    dl_wcs_copy(f, MAX_PATH * 2, big_dir); dl_wcs_append(f, MAX_PATH * 2, L"\\big_old.bin");
    write_dummy_file(f, 10000, 120);
    dl_wcs_copy(f, MAX_PATH * 2, big_dir); dl_wcs_append(f, MAX_PATH * 2, L"\\big_new.bin");
    write_dummy_file(f, 10000, 10);
    dl_wcs_copy(f, MAX_PATH * 2, big_dir); dl_wcs_append(f, MAX_PATH * 2, L"\\small_old.bin");
    write_dummy_file(f, 500, 120);

    memset(&g, 0, sizeof(g));
    dl_scan_collect_dir_to_group(&g, big_dir, NULL, 0, 4096, 90, &opts, &sctx, now);
    check_true("large old file matched count == 1", g.file_count == 1);
    check_true("large old file is big_old.bin", group_contains_substr(&g, L"big_old.bin"));
    free_group_files(&g);

    /* 3. Cooperative cancellation test */
    volatile LONG cancel = 1;
    opts.cancel_flag = &cancel;
    memset(&g, 0, sizeof(g));
    bool completed = dl_scan_collect_dir_to_group(&g, dl_dir, NULL, 0, 0, 0, &opts, &sctx, now);
    check_true("cancel flag stops scan", !completed && g.file_count == 0);
    free_group_files(&g);
    opts.cancel_flag = NULL;

    /* 4. Browser profile isolation test (MUST include caches, NEVER credentials/history/IDB) */
    wchar_t ud[MAX_PATH * 2], prof[MAX_PATH * 2], sub[MAX_PATH * 2];
    dl_wcs_copy(ud, MAX_PATH * 2, root); dl_wcs_append(ud, MAX_PATH * 2, L"\\Google");
    make_dir_p(ud);
    dl_wcs_append(ud, MAX_PATH * 2, L"\\Chrome");
    make_dir_p(ud);
    dl_wcs_append(ud, MAX_PATH * 2, L"\\User Data");
    make_dir_p(ud);

    dl_wcs_copy(prof, MAX_PATH * 2, ud); dl_wcs_append(prof, MAX_PATH * 2, L"\\Default");
    make_dir_p(prof);

    /* Allowed cache dirs */
    dl_wcs_copy(sub, MAX_PATH * 2, prof); dl_wcs_append(sub, MAX_PATH * 2, L"\\Cache"); make_dir_p(sub);
    dl_wcs_copy(f, MAX_PATH * 2, sub); dl_wcs_append(f, MAX_PATH * 2, L"\\data_3"); write_dummy_file(f, 2048, 1);

    dl_wcs_copy(sub, MAX_PATH * 2, prof); dl_wcs_append(sub, MAX_PATH * 2, L"\\Code Cache"); make_dir_p(sub);
    dl_wcs_copy(f, MAX_PATH * 2, sub); dl_wcs_append(f, MAX_PATH * 2, L"\\js_blob"); write_dummy_file(f, 1024, 1);

    dl_wcs_copy(sub, MAX_PATH * 2, prof); dl_wcs_append(sub, MAX_PATH * 2, L"\\GPUCache"); make_dir_p(sub);
    dl_wcs_copy(f, MAX_PATH * 2, sub); dl_wcs_append(f, MAX_PATH * 2, L"\\gpu_blob"); write_dummy_file(f, 512, 1);

    /* Forbidden sensitive profile data */
    dl_wcs_copy(f, MAX_PATH * 2, prof); dl_wcs_append(f, MAX_PATH * 2, L"\\Login Data"); write_dummy_file(f, 4096, 1);
    dl_wcs_copy(f, MAX_PATH * 2, prof); dl_wcs_append(f, MAX_PATH * 2, L"\\History"); write_dummy_file(f, 4096, 1);
    dl_wcs_copy(f, MAX_PATH * 2, prof); dl_wcs_append(f, MAX_PATH * 2, L"\\Bookmarks"); write_dummy_file(f, 1024, 1);
    dl_wcs_copy(sub, MAX_PATH * 2, prof); dl_wcs_append(sub, MAX_PATH * 2, L"\\Network"); make_dir_p(sub);
    dl_wcs_copy(f, MAX_PATH * 2, sub); dl_wcs_append(f, MAX_PATH * 2, L"\\Cookies"); write_dummy_file(f, 4096, 1);
    dl_wcs_copy(sub, MAX_PATH * 2, prof); dl_wcs_append(sub, MAX_PATH * 2, L"\\IndexedDB"); make_dir_p(sub);
    dl_wcs_copy(f, MAX_PATH * 2, sub); dl_wcs_append(f, MAX_PATH * 2, L"\\site.db"); write_dummy_file(f, 8192, 1);
    dl_wcs_copy(sub, MAX_PATH * 2, prof); dl_wcs_append(sub, MAX_PATH * 2, L"\\Service Worker"); make_dir_p(sub);
    dl_wcs_copy(f, MAX_PATH * 2, sub); dl_wcs_append(f, MAX_PATH * 2, L"\\sw.js"); write_dummy_file(f, 8192, 1);

    memset(&g, 0, sizeof(g));
    dl_scan_chromium_user_data_to_group(&g, ud, &opts, &sctx, now);
    check_true("browser cache picked exactly 3 cache files", g.file_count == 3);
    check_true("browser cache sum == 3584", g.disk_bytes == 3584);
    check_true("browser cache includes data_3", group_contains_substr(&g, L"data_3"));
    check_true("browser cache skips Login Data", !group_contains_substr(&g, L"Login Data"));
    check_true("browser cache skips Cookies", !group_contains_substr(&g, L"Cookies"));
    check_true("browser cache skips History", !group_contains_substr(&g, L"History"));
    check_true("browser cache skips Bookmarks", !group_contains_substr(&g, L"Bookmarks"));
    check_true("browser cache skips IndexedDB", !group_contains_substr(&g, L"site.db"));
    check_true("browser cache skips Service Worker", !group_contains_substr(&g, L"sw.js"));
    free_group_files(&g);

    delete_tree(root);
}

static void test_live_light_scan_smoke(void) {
    /* Quick non-admin Light scan smoke test on live profile (read-only, zero deletes). */
    DL_ScanOptions opts;
    dl_scan_options_init_defaults(&opts, DL_MODE_LIGHT);
    opts.use_running_override = true;
    opts.running_mask_override = DL_APP_CHROME; /* pretend Chrome is open */

    DL_ScanResult res;
    bool ok = dl_scan_run(&opts, &res);
    check_true("live light scan succeeded", ok);
    check_true("live light scan not cancelled", !res.was_cancelled);
    check_true("live light scan running mask honored", res.running_mask == DL_APP_CHROME);

    /* If Chrome exists on this PC, its row must be DL_RISK_IN_USE and unchecked. */
    for (size_t i = 0; i < res.groups_len; i++) {
        if (res.groups[i].app_flag == DL_APP_CHROME) {
            check_true("Chrome marked IN_USE when running", res.groups[i].risk == DL_RISK_IN_USE);
            check_true("Chrome unchecked when running", !res.groups[i].checked_default);
        }
        /* No Info/Deep items should appear in Light mode. */
        check_true("Light mode excludes Info rows", res.groups[i].risk != DL_RISK_INFO);
        check_true("Light mode excludes Check rows", res.groups[i].risk != DL_RISK_CHECK);
    }

    wchar_t safe_s[32], skip_s[32];
    dl_format_bytes(res.total_safe_bytes, safe_s, 32);
    dl_format_bytes(res.total_skipped_bytes, skip_s, 32);
    wprintf(L"Live Light scan (read-only): %zu groups, Safe=%ls, Skipped=%ls (%llu items), %llums\n",
            res.groups_len, safe_s, skip_s,
            (unsigned long long)res.total_skipped_count,
            (unsigned long long)res.scan_duration_ms);

    dl_scan_result_free(&res);
}

int main(void) {
    test_drives_and_apps();
    test_scanner_rules_and_safety();
    test_live_light_scan_smoke();

    printf("\nDiskLight Step 2 Scanner Tests: %d passed, %d failed\n", g_passed, g_failed);
    return (g_failed == 0) ? 0 : 1;
}
