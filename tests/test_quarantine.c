#include "dl_types.h"
#include "dl_format.h"
#include "dl_safety.h"
#include "dl_quarantine.h"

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

static void check_wstr(const char *name, const wchar_t *got, const wchar_t *expected) {
    if (got && expected && wcscmp(got, expected) == 0) {
        g_passed++;
    } else {
        g_failed++;
        wprintf(L"FAIL: %hs | got='%ls' expected='%ls'\n", name,
                got ? got : L"(null)", expected ? expected : L"(null)");
    }
}

static bool file_exists(const wchar_t *path) {
    DWORD a = GetFileAttributesW(path);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

static bool write_text_file(const wchar_t *path, const char *content) {
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    DWORD written = 0;
    BOOL ok = WriteFile(h, content, (DWORD)strlen(content), &written, NULL);
    CloseHandle(h);
    return ok != 0;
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
            delete_tree(child);
        } else {
            SetFileAttributesW(child, FILE_ATTRIBUTE_NORMAL);
            DeleteFileW(child);
        }
    } while (FindNextFileW(h, &ffd));
    FindClose(h);
    RemoveDirectoryW(dir);
}

static void test_root_and_thresholds(void) {
    wchar_t buf[512];

    check_true("C: matches app_data on C:",
               dl_quarantine_root_for_drive(L'c', L"C:\\Users\\Alice\\AppData\\Local\\DiskLight", buf, 512));
    check_wstr("C: quarantine path", buf, L"C:\\Users\\Alice\\AppData\\Local\\DiskLight\\Quarantine");

    check_true("D: gets per-drive .DiskLight-Quarantine",
               dl_quarantine_root_for_drive(L'D', L"C:\\Users\\Alice\\AppData\\Local\\DiskLight", buf, 512));
    check_wstr("D: quarantine path", buf, L"D:\\.DiskLight-Quarantine");

    check_true("getting big when over 5 GB",
               dl_quarantine_is_getting_big(DL_DEFAULT_QUARANTINE_WARN_BYTES, 80ULL * 1024 * 1024 * 1024,
                                            DL_DEFAULT_QUARANTINE_WARN_BYTES, DL_DEFAULT_LOW_FREE_WARN_BYTES));
    check_true("getting big when drive < 5 GB free",
               dl_quarantine_is_getting_big(100ULL, 2ULL * 1024 * 1024 * 1024,
                                            DL_DEFAULT_QUARANTINE_WARN_BYTES, DL_DEFAULT_LOW_FREE_WARN_BYTES));
    check_true("not getting big when healthy",
               !dl_quarantine_is_getting_big(1ULL * 1024 * 1024 * 1024, 50ULL * 1024 * 1024 * 1024,
                                             DL_DEFAULT_QUARANTINE_WARN_BYTES, DL_DEFAULT_LOW_FREE_WARN_BYTES));
}

static void test_move_restore_delete_flow(void) {
    wchar_t cwd[MAX_PATH];
    GetCurrentDirectoryW(MAX_PATH, cwd);

    wchar_t sandbox[MAX_PATH * 2], src_dir[MAX_PATH * 2], sub_dir[MAX_PATH * 2], q_root[MAX_PATH * 2];
    dl_wcs_copy(sandbox, MAX_PATH * 2, cwd); dl_wcs_append(sandbox, MAX_PATH * 2, L"\\build\\q_sandbox");
    delete_tree(sandbox);
    CreateDirectoryW(sandbox, NULL);

    dl_wcs_copy(src_dir, MAX_PATH * 2, sandbox); dl_wcs_append(src_dir, MAX_PATH * 2, L"\\src");
    dl_wcs_copy(sub_dir, MAX_PATH * 2, src_dir); dl_wcs_append(sub_dir, MAX_PATH * 2, L"\\nested");
    dl_wcs_copy(q_root,  MAX_PATH * 2, sandbox); dl_wcs_append(q_root,  MAX_PATH * 2, L"\\TestQ");
    CreateDirectoryW(src_dir, NULL);
    CreateDirectoryW(sub_dir, NULL);

    wchar_t f_plain[MAX_PATH * 2], f_unicode[MAX_PATH * 2], f_locked[MAX_PATH * 2], f_dup[MAX_PATH * 2];
    dl_wcs_copy(f_plain,   MAX_PATH * 2, src_dir); dl_wcs_append(f_plain,   MAX_PATH * 2, L"\\cache_a.tmp");
    dl_wcs_copy(f_unicode, MAX_PATH * 2, sub_dir); dl_wcs_append(f_unicode, MAX_PATH * 2, L"\\caf\x00E9_notes.tmp");
    dl_wcs_copy(f_locked,  MAX_PATH * 2, src_dir); dl_wcs_append(f_locked,  MAX_PATH * 2, L"\\in_use.tmp");
    dl_wcs_copy(f_dup,     MAX_PATH * 2, src_dir); dl_wcs_append(f_dup,     MAX_PATH * 2, L"\\collide.tmp");

    check_true("create plain file",   write_text_file(f_plain, "hello plain"));
    check_true("create unicode file", write_text_file(f_unicode, "hello unicode"));
    check_true("create locked file",  write_text_file(f_locked, "locked content"));
    check_true("create collide file", write_text_file(f_dup, "original version"));

    /* Hold an exclusive handle so move engine hits ERROR_SHARING_VIOLATION. */
    HANDLE h_lock = CreateFileW(f_locked, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    check_true("opened exclusive lock", h_lock != INVALID_HANDLE_VALUE);

    DL_SafetyContext sctx = {0};
    sctx.windows_dir       = L"C:\\Windows";
    sctx.program_files     = L"C:\\Program Files";
    sctx.program_files_x86 = L"C:\\Program Files (x86)";
    sctx.program_data      = L"C:\\ProgramData";
    sctx.users_root        = L"C:\\Users";
    sctx.current_user_dir  = L"C:\\Users\\TestAlice";

    /* Deliberately include a hard-denied Windows file to prove move engine blocks it! */
    DL_QItemToMove items[5] = {
        { f_plain,                               DL_CAT_USER_TEMP,     L"User Temp",   11 },
        { f_unicode,                             DL_CAT_BROWSER_CACHE, L"Chrome Cache",13 },
        { f_locked,                              DL_CAT_USER_TEMP,     L"User Temp",   14 },
        { f_dup,                                 DL_CAT_USER_TEMP,     L"User Temp",   16 },
        { L"C:\\Windows\\System32\\notepad.exe", DL_CAT_USER_TEMP,     L"Bad Rule",   999 }
    };

    DL_QMoveResult mr;
    bool ok = dl_quarantine_move_items(items, 5, DL_MODE_LIGHT, NULL, q_root, &sctx, NULL, &mr);
    check_true("move batch committed cleanly", ok);
    check_true("moved_count == 3", mr.moved_count == 3);
    check_true("skipped_count == 2 (locked + Windows)", mr.skipped_count == 2);
    check_true("plain moved out of src", !file_exists(f_plain));
    check_true("unicode moved out of src", !file_exists(f_unicode));
    check_true("collide moved out of src", !file_exists(f_dup));
    check_true("locked stayed in place", file_exists(f_locked));

    /* Verify README.txt and manifest.tsv exist inside Quarantine root. */
    wchar_t readme_p[MAX_PATH * 2], manifest_p[MAX_PATH * 2];
    dl_wcs_copy(readme_p,   MAX_PATH * 2, q_root); dl_wcs_append(readme_p,   MAX_PATH * 2, L"\\README.txt");
    dl_wcs_copy(manifest_p, MAX_PATH * 2, q_root); dl_wcs_append(manifest_p, MAX_PATH * 2, L"\\manifest.tsv");
    check_true("README.txt created", file_exists(readme_p));
    check_true("manifest.tsv created", file_exists(manifest_p));

    CloseHandle(h_lock);
    dl_q_move_result_free(&mr);

    /* Load manifest back and verify Unicode round-trip! */
    const wchar_t *roots[1] = { q_root };
    DL_QList list;
    check_true("load manifest", dl_quarantine_load_roots(roots, 1, &list));
    check_true("manifest has 3 entries", list.len == 3);
    check_true("manifest total_bytes == 40", list.total_bytes == 40);

    bool found_unicode = false;
    size_t idx_unicode = 0, idx_collide = 0, idx_plain = 0;
    for (size_t i = 0; i < list.len; i++) {
        if (wcscmp(list.items[i].original_path, f_unicode) == 0) {
            found_unicode = true;
            idx_unicode = i;
        } else if (wcscmp(list.items[i].original_path, f_dup) == 0) {
            idx_collide = i;
        } else if (wcscmp(list.items[i].original_path, f_plain) == 0) {
            idx_plain = i;
        }
    }
    check_true("unicode path round-tripped cleanly", found_unicode);

    /* Delete parent directory before restoring unicode file (tests auto-recreate!). */
    DeleteFileW(f_locked);
    RemoveDirectoryW(sub_dir);
    check_true("nested parent dir removed", GetFileAttributesW(sub_dir) == INVALID_FILE_ATTRIBUTES);

    /* Create a NEW file at collide.tmp (tests non-overwrite restore!). */
    check_true("recreate collide.tmp", write_text_file(f_dup, "brand new file"));

    size_t restore_idx[2] = { idx_unicode, idx_collide };
    DL_QRestoreResult rr;
    check_true("restore succeeded", dl_quarantine_restore_indices(&list, restore_idx, 2, &rr));
    check_true("restored_count == 2", rr.restored_count == 2);
    check_true("renamed_count == 1 (no overwrite)", rr.renamed_count == 1);
    check_true("unicode restored to original path", file_exists(f_unicode));

    wchar_t restored_alt[MAX_PATH * 2];
    dl_wcs_copy(restored_alt, MAX_PATH * 2, src_dir);
    dl_wcs_append(restored_alt, MAX_PATH * 2, L"\\collide (restored).tmp");
    check_true("collide restored as '(restored)' copy", file_exists(restored_alt));
    check_true("brand new collide.tmp still untouched", file_exists(f_dup));
    dl_q_list_free(&list);

    /* Reload manifest — only plain entry should remain. */
    check_true("reload manifest after restore", dl_quarantine_load_roots(roots, 1, &list));
    check_true("1 entry left in Quarantine", list.len == 1);
    (void)idx_plain;

    /* Test retention policy: max_age_days = 0 ("Never") does NOT delete! */
    DL_QDeleteResult dr;
    check_true("prune 0 days (Never) succeeds",
               dl_quarantine_prune_older_than(roots, 1, 0, dl_unix_now_sec() + 9999999ULL, &dr));
    check_true("prune 0 deleted nothing", dr.deleted_count == 0);

    /* Test permanent delete inside Quarantine ONLY (tampered path MUST be refused!). */
    wchar_t outside_file[MAX_PATH * 2];
    dl_wcs_copy(outside_file, MAX_PATH * 2, src_dir);
    dl_wcs_append(outside_file, MAX_PATH * 2, L"\\must_survive.txt");
    check_true("create outside decoy", write_text_file(outside_file, "do not delete"));

    DL_QList fake_list;
    memset(&fake_list, 0, sizeof(fake_list));
    DL_QEntry bad_entry = { q_root, L"b", DL_MODE_LIGHT, DL_CAT_USER_TEMP, L"t",
                            outside_file, outside_file, 13, 0 };
    fake_list.items = &bad_entry;
    fake_list.len = 1;
    size_t zero = 0;
    dl_quarantine_delete_indices(&fake_list, &zero, 1, &dr);
    check_true("refused permanent delete outside Quarantine", dr.failed_count == 1 && file_exists(outside_file));

    /* Test Empty All on real Quarantine entry. */
    check_true("empty_all succeeded", dl_quarantine_empty_all(&list, &dr));
    check_true("empty_all deleted 1 entry", dr.deleted_count == 1);
    dl_q_list_free(&list);

    check_true("reload after empty_all is empty", dl_quarantine_load_roots(roots, 1, &list) && list.len == 0);
    dl_q_list_free(&list);

    /* Cleanup sandbox completely. */
    delete_tree(sandbox);
}

int main(void) {
    test_root_and_thresholds();
    test_move_restore_delete_flow();

    printf("\nDiskLight Step 3 Quarantine Tests: %d passed, %d failed\n", g_passed, g_failed);
    return (g_failed == 0) ? 0 : 1;
}
