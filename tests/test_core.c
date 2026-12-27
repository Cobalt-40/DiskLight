#include "dl_types.h"
#include "dl_format.h"
#include "dl_safety.h"
#include "dl_config.h"
#include "strings_en.h"

#include <stdio.h>
#include <string.h>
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

static void check_verdict(const char *name, const wchar_t *path,
                          const DL_SafetyContext *ctx, DL_SafetyVerdict expected) {
    DL_SafetyVerdict got = dl_safety_check_move_path_w(path, ctx);
    if (got == expected) {
        g_passed++;
    } else {
        g_failed++;
        wprintf(L"FAIL: %hs | path='%ls' got=%d (%ls) expected=%d (%ls)\n",
                name, path ? path : L"(null)",
                (int)got, dl_safety_verdict_text(got),
                (int)expected, dl_safety_verdict_text(expected));
    }
}

static FILETIME make_local_ft(WORD y, WORD m, WORD d, WORD hh, WORD mm) {
    SYSTEMTIME st_loc = {0};
    st_loc.wYear = y;
    st_loc.wMonth = m;
    st_loc.wDay = d;
    st_loc.wHour = hh;
    st_loc.wMinute = mm;
    SYSTEMTIME st_utc = {0};
    TzSpecificLocalTimeToSystemTime(NULL, &st_loc, &st_utc);
    FILETIME ft = {0};
    SystemTimeToFileTime(&st_utc, &ft);
    return ft;
}

static void test_format_bytes(void) {
    wchar_t buf[64];
    dl_format_bytes(0ULL, buf, 64);
    check_wstr("bytes 0", buf, L"0 B");

    dl_format_bytes(512ULL, buf, 64);
    check_wstr("bytes 512", buf, L"512 B");

    dl_format_bytes(1024ULL, buf, 64);
    check_wstr("bytes 1 KB", buf, L"1.0 KB");

    dl_format_bytes(1536ULL, buf, 64);
    check_wstr("bytes 1.5 KB", buf, L"1.5 KB");

    dl_format_bytes(182ULL * 1024ULL * 1024ULL, buf, 64);
    check_wstr("bytes 182 MB", buf, L"182 MB");

    dl_format_bytes((uint64_t)(4.9 * 1024.0 * 1024.0 * 1024.0), buf, 64);
    check_wstr("bytes 4.9 GB", buf, L"4.9 GB");

    dl_format_bytes(1023ULL * 1024ULL + 1023ULL, buf, 64);
    check_wstr("bytes rollover -> 1.0 MB", buf, L"1.0 MB");

    dl_format_bytes(3ULL * 1024ULL * 1024ULL * 1024ULL * 1024ULL, buf, 64);
    check_wstr("bytes 3.0 TB", buf, L"3.0 TB");
}

static void test_format_count(void) {
    wchar_t buf[64];
    dl_format_count(0ULL, buf, 64);
    check_wstr("count 0", buf, L"0");

    dl_format_count(999ULL, buf, 64);
    check_wstr("count 999", buf, L"999");

    dl_format_count(1842ULL, buf, 64);
    check_wstr("count 1,842", buf, L"1,842");

    dl_format_count(1234567890ULL, buf, 64);
    check_wstr("count 1,234,567,890", buf, L"1,234,567,890");
}

static void test_format_dates(void) {
    wchar_t buf[64];
    FILETIME now = make_local_ft(2026, 12, 27, 22, 30);
    FILETIME today_early = make_local_ft(2026, 12, 27, 9, 5);
    FILETIME yest = make_local_ft(2026, 12, 26, 23, 55);
    FILETIME older = make_local_ft(2026, 12, 20, 14, 0);
    FILETIME thirty_days = make_local_ft(2026, 11, 27, 22, 30);
    FILETIME future = make_local_ft(2026, 12, 28, 1, 0);

    dl_format_filetime_friendly(today_early, now, buf, 64);
    check_wstr("friendly today", buf, L"Today 09:05");

    dl_format_filetime_friendly(yest, now, buf, 64);
    check_wstr("friendly yesterday", buf, L"Yesterday 23:55");

    dl_format_filetime_friendly(older, now, buf, 64);
    check_wstr("friendly older date", buf, L"Dec 20, 2026");

    FILETIME zero = {0, 0};
    dl_format_filetime_friendly(zero, now, buf, 64);
    check_wstr("friendly zero filetime", buf, L"Unknown date");

    check_true("age 30 days", dl_filetime_age_days(thirty_days, now) == 30ULL);
    check_true("age 7 days", dl_filetime_age_days(older, now) == 7ULL);
    check_true("age future -> 0", dl_filetime_age_days(future, now) == 0ULL);
}

static void test_path_helpers(void) {
    wchar_t buf[512];

    check_true("canon normal", dl_path_canonicalize_w(L"c:/Users/Alice/Temp/", buf, 512));
    check_wstr("canon normal value", buf, L"C:\\Users\\Alice\\Temp");

    check_true("canon dotdot", dl_path_canonicalize_w(L"C:\\Users\\Alice\\Downloads\\..\\Temp\\foo.tmp", buf, 512));
    check_wstr("canon dotdot value", buf, L"C:\\Users\\Alice\\Temp\\foo.tmp");

    check_true("canon root keeps slash", dl_path_canonicalize_w(L"d:\\", buf, 512));
    check_wstr("canon root value", buf, L"D:\\");

    check_true("canon strips extended prefix", dl_path_canonicalize_w(L"\\\\?\\C:\\Users\\Alice\\a.txt", buf, 512));
    check_wstr("canon strips extended value", buf, L"C:\\Users\\Alice\\a.txt");

    check_true("canon rejects UNC", !dl_path_canonicalize_w(L"\\\\server\\share\\file.txt", buf, 512));
    check_true("canon rejects \\\\?\\UNC", !dl_path_canonicalize_w(L"\\\\?\\UNC\\server\\share\\file.txt", buf, 512));
    check_true("canon rejects device path", !dl_path_canonicalize_w(L"\\\\.\\PhysicalDrive0", buf, 512));
    check_true("canon rejects ADS colon", !dl_path_canonicalize_w(L"C:\\Temp\\foo.txt:secret", buf, 512));
    check_true("canon rejects drive-relative", !dl_path_canonicalize_w(L"C:foo.txt", buf, 512));

    check_true("extended prefix added", dl_path_to_extended_w(L"C:\\Temp\\foo.tmp", buf, 512));
    check_wstr("extended prefix value", buf, L"\\\\?\\C:\\Temp\\foo.tmp");

    check_true("extended idempotent", dl_path_to_extended_w(L"\\\\?\\D:\\Cache\\x", buf, 512));
    check_wstr("extended idempotent value", buf, L"\\\\?\\D:\\Cache\\x");

    /* Segment boundary checks */
    check_true("same_or_under exact", dl_path_is_same_or_under(L"C:\\Windows", L"c:\\windows"));
    check_true("same_or_under child", dl_path_is_same_or_under(L"C:\\Windows\\Temp\\a", L"C:\\Windows"));
    check_true("same_or_under no false prefix", !dl_path_is_same_or_under(L"C:\\WindowsTemp\\a", L"C:\\Windows"));
    check_true("strictly_under false when equal", !dl_path_is_strictly_under(L"C:\\Windows", L"C:\\Windows"));
    check_true("strictly_under true for child", dl_path_is_strictly_under(L"C:\\Windows\\System32", L"C:\\Windows"));
}

static void test_safety_deny_list(void) {
    DL_SafetyContext ctx = {0};
    ctx.windows_dir       = L"C:\\Windows";
    ctx.program_files     = L"C:\\Program Files";
    ctx.program_files_x86 = L"C:\\Program Files (x86)";
    ctx.program_data      = L"C:\\ProgramData";
    ctx.users_root        = L"C:\\Users";
    ctx.current_user_dir  = L"C:\\Users\\Alice";
    ctx.onedrive_dir      = L"C:\\Users\\Alice\\OneDrive";
    ctx.onedrive_comm_dir = L"D:\\WorkOneDrive";

    /* Allowed targets */
    check_verdict("allow user temp",
                  L"C:\\Users\\Alice\\AppData\\Local\\Temp\\abc.tmp", &ctx, DL_SAFE_OK);
    check_verdict("allow chrome cache",
                  L"C:\\Users\\Alice\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Cache\\data_3", &ctx, DL_SAFE_OK);
    check_verdict("allow chrome code cache",
                  L"C:\\Users\\Alice\\AppData\\Local\\Google\\Chrome\\User Data\\Profile 1\\Code Cache\\js\\abc", &ctx, DL_SAFE_OK);
    check_verdict("allow firefox cache2",
                  L"C:\\Users\\Alice\\AppData\\Local\\Mozilla\\Firefox\\Profiles\\xyz.default-release\\cache2\\entries\\1", &ctx, DL_SAFE_OK);
    check_verdict("allow old installer in downloads",
                  L"C:\\Users\\Alice\\Downloads\\setup.exe", &ctx, DL_SAFE_OK);
    check_verdict("allow sibling name C:\\WindowsTemp",
                  L"C:\\WindowsTemp\\old.log", &ctx, DL_SAFE_OK);
    check_verdict("allow benign file on D:",
                  L"D:\\Downloads\\archive.zip", &ctx, DL_SAFE_OK);

    /* Hard-denied targets */
    check_verdict("deny empty", L"", &ctx, DL_SAFE_DENY_EMPTY);
    check_verdict("deny UNC", L"\\\\nas\\share\\old.zip", &ctx, DL_SAFE_DENY_NETWORK_OR_DEVICE);
    check_verdict("deny device", L"\\\\.\\C:\\foo", &ctx, DL_SAFE_DENY_NETWORK_OR_DEVICE);
    check_verdict("deny drive root C:", L"C:\\", &ctx, DL_SAFE_DENY_DRIVE_ROOT);
    check_verdict("deny drive root D:", L"D:\\", &ctx, DL_SAFE_DENY_DRIVE_ROOT);
    check_verdict("deny Windows", L"C:\\Windows\\System32\\cmd.exe", &ctx, DL_SAFE_DENY_WINDOWS_SYSTEM);
    check_verdict("deny dotdot traversal to Windows",
                  L"C:\\Users\\Alice\\AppData\\Local\\Temp\\..\\..\\..\\..\\..\\Windows\\explorer.exe",
                  &ctx, DL_SAFE_DENY_WINDOWS_SYSTEM);
    check_verdict("deny System Volume Information on D:",
                  L"D:\\System Volume Information\\foo", &ctx, DL_SAFE_DENY_WINDOWS_SYSTEM);
    check_verdict("deny $Recycle.Bin on D:",
                  L"D:\\$Recycle.Bin\\S-1-5-21\\x", &ctx, DL_SAFE_DENY_WINDOWS_SYSTEM);
    check_verdict("deny Program Files",
                  L"C:\\Program Files\\App\\app.exe", &ctx, DL_SAFE_DENY_PROGRAM_FILES);
    check_verdict("deny Program Files (x86)",
                  L"C:\\Program Files (x86)\\App\\app.exe", &ctx, DL_SAFE_DENY_PROGRAM_FILES);
    check_verdict("deny ProgramData",
                  L"C:\\ProgramData\\Microsoft\\something", &ctx, DL_SAFE_DENY_PROGRAM_DATA);
    check_verdict("deny user root C:\\Users",
                  L"C:\\Users", &ctx, DL_SAFE_DENY_USER_ROOT);
    check_verdict("deny own profile root",
                  L"C:\\Users\\Alice", &ctx, DL_SAFE_DENY_USER_ROOT);
    check_verdict("deny other Windows user",
                  L"C:\\Users\\Bob\\AppData\\Local\\Temp\\junk.tmp", &ctx, DL_SAFE_DENY_OTHER_USER);
    check_verdict("deny OneDrive",
                  L"C:\\Users\\Alice\\OneDrive\\Documents\\report.pdf", &ctx, DL_SAFE_DENY_CLOUD_SYNC);
    check_verdict("deny OneDriveCommercial",
                  L"D:\\WorkOneDrive\\deck.pptx", &ctx, DL_SAFE_DENY_CLOUD_SYNC);
    check_verdict("deny .ssh",
                  L"C:\\Users\\Alice\\.ssh\\id_ed25519", &ctx, DL_SAFE_DENY_SECRETS);
    check_verdict("deny .gnupg",
                  L"C:\\Users\\Alice\\.gnupg\\secring.gpg", &ctx, DL_SAFE_DENY_SECRETS);
    check_verdict("deny Chrome Login Data",
                  L"C:\\Users\\Alice\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data", &ctx, DL_SAFE_DENY_BROWSER_DATA);
    check_verdict("deny Chrome Cookies",
                  L"C:\\Users\\Alice\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Network\\Cookies", &ctx, DL_SAFE_DENY_BROWSER_DATA);
    check_verdict("deny Chrome History",
                  L"C:\\Users\\Alice\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\History", &ctx, DL_SAFE_DENY_BROWSER_DATA);
    check_verdict("deny Chrome Bookmarks",
                  L"C:\\Users\\Alice\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Bookmarks", &ctx, DL_SAFE_DENY_BROWSER_DATA);
    check_verdict("deny Chrome IndexedDB",
                  L"C:\\Users\\Alice\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\IndexedDB\\https_example.com_0.indexeddb.leveldb\\000003.log", &ctx, DL_SAFE_DENY_BROWSER_DATA);
    check_verdict("deny Chrome Service Worker",
                  L"C:\\Users\\Alice\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Service Worker\\CacheStorage\\abc", &ctx, DL_SAFE_DENY_BROWSER_DATA);
    check_verdict("deny Firefox logins.json",
                  L"C:\\Users\\Alice\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\xyz.default\\logins.json", &ctx, DL_SAFE_DENY_BROWSER_DATA);
    check_verdict("deny Firefox key4.db",
                  L"C:\\Users\\Alice\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\xyz.default\\key4.db", &ctx, DL_SAFE_DENY_BROWSER_DATA);
    check_verdict("deny DiskLight Quarantine on D:",
                  L"D:\\.DiskLight-Quarantine\\batch1\\manifest.txt", &ctx, DL_SAFE_DENY_QUARANTINE_INTERNAL);
    check_verdict("deny DiskLight Quarantine on C:",
                  L"C:\\Users\\Alice\\AppData\\Local\\DiskLight\\Quarantine\\batch1\\a.tmp", &ctx, DL_SAFE_DENY_QUARANTINE_INTERNAL);

    /* Ensure plain-English explanation strings exist for every verdict. */
    for (int i = 0; i <= (int)DL_SAFE_DENY_CANON_FAILED; i++) {
        const wchar_t *txt = dl_safety_verdict_text((DL_SafetyVerdict)i);
        check_true("verdict text non-empty", txt != NULL && txt[0] != L'\0');
    }
}

static void test_config_excludes_and_save(void) {
    wchar_t cwd[MAX_PATH];
    GetCurrentDirectoryW(MAX_PATH, cwd);
    wchar_t dir[MAX_PATH * 2], ini[MAX_PATH * 2];
    dl_wcs_copy(dir, MAX_PATH * 2, cwd); dl_wcs_append(dir, MAX_PATH * 2, L"\\build\\cfg_sandbox");
    CreateDirectoryW(dir, NULL);
    dl_wcs_copy(ini, MAX_PATH * 2, dir); dl_wcs_append(ini, MAX_PATH * 2, L"\\DiskLight.ini");
    DeleteFileW(ini);

    DL_Config c;
    memset(&c, 0, sizeof(c));
    c.old_installer_days = 45;
    c.large_file_mb      = 250;
    c.large_file_days    = 60;
    c.warn_quarantine_gb = 8;
    dl_wcs_copy(c.data_dir, MAX_PATH * 2, dir);
    dl_wcs_copy(c.ini_path, MAX_PATH * 2, ini);

    check_true("add exclude first time", dl_config_add_exclude(&c, L"D:\\KeepMe\\"));
    check_true("dedup exclude case-insensitive", !dl_config_add_exclude(&c, L"d:/keepme"));
    check_true("add second exclude", dl_config_add_exclude(&c, L"C:\\Temp\\SaveThis"));
    check_true("exclude_len == 2", c.exclude_len == 2);
    check_true("config save atomic", dl_config_save(&c));
    dl_config_remove_exclude(&c, 0);
    check_true("exclude_len == 1 after remove", c.exclude_len == 1);
    check_wstr("remaining exclude", c.exclude_dirs[0], L"C:\\Temp\\SaveThis");
    dl_config_free(&c);

    DeleteFileW(ini);
    RemoveDirectoryW(dir);
}

int main(void) {
    test_format_bytes();
    test_format_count();
    test_format_dates();
    test_path_helpers();
    test_safety_deny_list();
    test_config_excludes_and_save();

    printf("\nDiskLight Step 1 Core Tests: %d passed, %d failed\n", g_passed, g_failed);
    return (g_failed == 0) ? 0 : 1;
}
