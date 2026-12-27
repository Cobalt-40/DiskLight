#include "dl_types.h"
#include "dl_format.h"
#include "dl_safety.h"
#include "dl_sha256.h"
#include "dl_duplicates.h"
#include "dl_admin_scan.h"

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

static void digest_to_hex(const uint8_t d[32], char hex[65]) {
    static const char *kHex = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        hex[i * 2]     = kHex[(d[i] >> 4) & 0xFu];
        hex[i * 2 + 1] = kHex[d[i] & 0xFu];
    }
    hex[64] = '\0';
}

static void test_sha256_nist_vectors(void) {
    uint8_t d[32];
    char hex[65];

    dl_sha256_bytes((const uint8_t *)"", 0, d);
    digest_to_hex(d, hex);
    check_true("sha256 empty",
               strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);

    dl_sha256_bytes((const uint8_t *)"abc", 3, d);
    digest_to_hex(d, hex);
    check_true("sha256 abc",
               strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);

    const char *multi = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    dl_sha256_bytes((const uint8_t *)multi, strlen(multi), d);
    digest_to_hex(d, hex);
    check_true("sha256 multi-block",
               strcmp(hex, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 0);
}

static bool write_bytes(const wchar_t *path, const uint8_t *data, size_t len) {
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD w = 0;
    BOOL ok = (len == 0) ? TRUE : WriteFile(h, data, (DWORD)len, &w, NULL);
    CloseHandle(h);
    return ok != 0;
}

static void delete_tree(const wchar_t *dir) {
    wchar_t pat[MAX_PATH * 2];
    dl_wcs_copy(pat, MAX_PATH * 2, dir);
    dl_wcs_append(pat, MAX_PATH * 2, L"\\*");
    WIN32_FIND_DATAW ffd;
    HANDLE h = FindFirstFileW(pat, &ffd);
    if (h == INVALID_HANDLE_VALUE) {
        RemoveDirectoryW(dir);
        return;
    }
    do {
        if (wcscmp(ffd.cFileName, L".") == 0 || wcscmp(ffd.cFileName, L"..") == 0) continue;
        wchar_t child[MAX_PATH * 2];
        dl_wcs_copy(child, MAX_PATH * 2, dir);
        dl_wcs_append(child, MAX_PATH * 2, L"\\");
        dl_wcs_append(child, MAX_PATH * 2, ffd.cFileName);
        if (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) delete_tree(child);
        else { SetFileAttributesW(child, FILE_ATTRIBUTE_NORMAL); DeleteFileW(child); }
    } while (FindNextFileW(h, &ffd));
    FindClose(h);
    RemoveDirectoryW(dir);
}

static void test_duplicates_pipeline(void) {
    wchar_t cwd[MAX_PATH];
    GetCurrentDirectoryW(MAX_PATH, cwd);
    wchar_t root[MAX_PATH * 2], git_dir[MAX_PATH * 2], nm_dir[MAX_PATH * 2];
    dl_wcs_copy(root, MAX_PATH * 2, cwd); dl_wcs_append(root, MAX_PATH * 2, L"\\build\\dup_sandbox");
    delete_tree(root);
    CreateDirectoryW(root, NULL);
    dl_wcs_copy(git_dir, MAX_PATH * 2, root); dl_wcs_append(git_dir, MAX_PATH * 2, L"\\.git");
    dl_wcs_copy(nm_dir, MAX_PATH * 2, root);  dl_wcs_append(nm_dir, MAX_PATH * 2, L"\\node_modules");
    CreateDirectoryW(git_dir, NULL);
    CreateDirectoryW(nm_dir, NULL);

    /* Create 200 KB buffers where middle differs (tests stage 2 -> stage 3 -> stage 4). */
    const size_t kBig = 200u * 1024u;
    uint8_t *buf_a = (uint8_t *)malloc(kBig);
    uint8_t *buf_b = (uint8_t *)malloc(kBig);
    memset(buf_a, 0x41, kBig);
    memcpy(buf_b, buf_a, kBig);
    buf_b[100u * 1024u] = 0x42; /* differs ONLY in the middle (outside first/last 64 KB!) */

    wchar_t p1[MAX_PATH * 2], p2[MAX_PATH * 2], p3[MAX_PATH * 2], p_diff[MAX_PATH * 2];
    wchar_t p_zero1[MAX_PATH * 2], p_zero2[MAX_PATH * 2];
    wchar_t p_hl_src[MAX_PATH * 2], p_hl_dst[MAX_PATH * 2];
    wchar_t p_git[MAX_PATH * 2], p_nm[MAX_PATH * 2];

    swprintf(p1, MAX_PATH * 2, L"%ls\\photo_a.bin", root);
    swprintf(p2, MAX_PATH * 2, L"%ls\\photo_b.bin", root);
    swprintf(p3, MAX_PATH * 2, L"%ls\\photo_c.bin", root);
    swprintf(p_diff, MAX_PATH * 2, L"%ls\\same_ends_diff_mid.bin", root);
    swprintf(p_zero1, MAX_PATH * 2, L"%ls\\empty1.bin", root);
    swprintf(p_zero2, MAX_PATH * 2, L"%ls\\empty2.bin", root);
    swprintf(p_hl_src, MAX_PATH * 2, L"%ls\\hardlink_a.bin", root);
    swprintf(p_hl_dst, MAX_PATH * 2, L"%ls\\hardlink_b.bin", root);
    swprintf(p_git, MAX_PATH * 2, L"%ls\\ignored_git.bin", git_dir);
    swprintf(p_nm,  MAX_PATH * 2, L"%ls\\ignored_nm.bin", nm_dir);

    check_true("write p1", write_bytes(p1, buf_a, kBig));
    check_true("write p2", write_bytes(p2, buf_a, kBig));
    check_true("write p3", write_bytes(p3, buf_a, kBig));
    check_true("write diff-middle", write_bytes(p_diff, buf_b, kBig));
    check_true("write empty1", write_bytes(p_zero1, NULL, 0));
    check_true("write empty2", write_bytes(p_zero2, NULL, 0));
    check_true("write git decoy", write_bytes(p_git, buf_a, kBig));
    check_true("write node_modules decoy", write_bytes(p_nm, buf_a, kBig));

    uint8_t hl_buf[4096];
    memset(hl_buf, 0x77, sizeof(hl_buf));
    check_true("write hl_src", write_bytes(p_hl_src, hl_buf, sizeof(hl_buf)));
    bool hl_ok = CreateHardLinkW(p_hl_dst, p_hl_src, NULL) != 0;
    check_true("created real NTFS hard link", hl_ok);

    DL_SafetyContext sctx = {0};
    sctx.windows_dir       = L"C:\\Windows";
    sctx.program_files     = L"C:\\Program Files";
    sctx.program_files_x86 = L"C:\\Program Files (x86)";
    sctx.program_data      = L"C:\\ProgramData";
    sctx.users_root        = L"C:\\Users";
    sctx.current_user_dir  = L"C:\\Users\\TestAlice";

    const wchar_t *roots[1] = { root };
    DL_DupResult res;
    check_true("dup find succeeded", dl_duplicates_find(roots, 1, 1, NULL, 0, &sctx, NULL, &res));
    check_true("exactly 1 dup group found", res.groups_len == 1);
    check_true("dup group has 3 exact copies (excludes diff-mid, .git, node_modules)",
               res.groups_len == 1 && res.groups[0].count == 3);
    check_true("reclaimable bytes == 2 * kBig",
               res.total_reclaimable_bytes == (uint64_t)kBig * 2ULL);
    if (hl_ok) {
        check_true("hard links skipped >= 2", res.hard_links_skipped >= 2);
    }

    dl_dup_result_free(&res);
    free(buf_a);
    free(buf_b);
    delete_tree(root);
}

static void test_admin_safety_carveout(void) {
    DL_SafetyContext ctx = {0};
    ctx.windows_dir       = L"C:\\Windows";
    ctx.program_files     = L"C:\\Program Files";
    ctx.program_files_x86 = L"C:\\Program Files (x86)";
    ctx.program_data      = L"C:\\ProgramData";
    ctx.users_root        = L"C:\\Users";
    ctx.current_user_dir  = L"C:\\Users\\Alice";

    /* Non-admin mode: Windows\Temp children MUST be denied. */
    ctx.allow_admin_sys_caches = false;
    check_true("non-admin denies Windows\\Temp file",
               dl_safety_check_move_path_w(L"C:\\Windows\\Temp\\a.tmp", &ctx) == DL_SAFE_DENY_WINDOWS_SYSTEM);
    check_true("non-admin denies WU Download file",
               dl_safety_check_move_path_w(L"C:\\Windows\\SoftwareDistribution\\Download\\u.cab", &ctx) == DL_SAFE_DENY_WINDOWS_SYSTEM);

    /* Admin mode: ONLY children of the 3 safe cache roots are allowed. */
    ctx.allow_admin_sys_caches = true;
    check_true("admin allows Windows\\Temp child",
               dl_safety_check_move_path_w(L"C:\\Windows\\Temp\\a.tmp", &ctx) == DL_SAFE_OK);
    check_true("admin allows WU Download child",
               dl_safety_check_move_path_w(L"C:\\Windows\\SoftwareDistribution\\Download\\u.cab", &ctx) == DL_SAFE_OK);
    check_true("admin allows Minidump child",
               dl_safety_check_move_path_w(L"C:\\Windows\\Minidump\\crash.dmp", &ctx) == DL_SAFE_OK);
    check_true("admin STILL denies Windows\\Temp folder itself",
               dl_safety_check_move_path_w(L"C:\\Windows\\Temp", &ctx) == DL_SAFE_DENY_WINDOWS_SYSTEM);
    check_true("admin STILL denies System32",
               dl_safety_check_move_path_w(L"C:\\Windows\\System32\\cmd.exe", &ctx) == DL_SAFE_DENY_WINDOWS_SYSTEM);
    check_true("admin STILL denies dotdot escape out of Temp",
               dl_safety_check_move_path_w(L"C:\\Windows\\Temp\\..\\System32\\kernel32.dll", &ctx) == DL_SAFE_DENY_WINDOWS_SYSTEM);

    /* Non-admin MFT probe should fail cleanly (no crash). */
    DL_MftVolumeInfo mft;
    (void)dl_mft_probe_volume(L'C', false, NULL, &mft);
    check_true("mft probe returns cleanly", true);
}

int main(void) {
    test_sha256_nist_vectors();
    test_duplicates_pipeline();
    test_admin_safety_carveout();

    printf("\nDiskLight Step 5 Tests: %d passed, %d failed\n", g_passed, g_failed);
    return (g_failed == 0) ? 0 : 1;
}
