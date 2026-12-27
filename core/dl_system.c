#include "dl_system.h"
#include "dl_format.h"

#include <tlhelp32.h>
#include <winioctl.h>
#include <string.h>

/* Return true if the volume's physical storage bus is USB/removable/external.
 * Many external USB SSDs/HDDs report DRIVE_FIXED in GetDriveTypeW, so this
 * extra check protects users from touching external drives by accident. */
static bool is_external_bus_drive(wchar_t drive_letter) {
    wchar_t vol_path[16] = L"\\\\.\\X:";
    vol_path[4] = drive_letter;

    HANDLE h = CreateFileW(vol_path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }

    STORAGE_PROPERTY_QUERY query;
    memset(&query, 0, sizeof(query));
    query.PropertyId = StorageDeviceProperty;
    query.QueryType  = PropertyStandardQuery;

    BYTE buf[512];
    memset(buf, 0, sizeof(buf));
    DWORD bytes_ret = 0;
    BOOL ok = DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY,
                              &query, sizeof(query),
                              buf, sizeof(buf),
                              &bytes_ret, NULL);
    CloseHandle(h);

    if (!ok || bytes_ret < sizeof(STORAGE_DEVICE_DESCRIPTOR)) {
        return false;
    }

    const STORAGE_DEVICE_DESCRIPTOR *desc = (const STORAGE_DEVICE_DESCRIPTOR *)buf;
    switch (desc->BusType) {
        case BusTypeUsb:
        case BusType1394:
        case BusTypeSd:
        case BusTypeMmc:
            return true;
        default:
            return false;
    }
}

bool dl_drive_get_space(const wchar_t *drive_root,
                        uint64_t *out_free, uint64_t *out_total) {
    if (out_free)  *out_free  = 0;
    if (out_total) *out_total = 0;
    if (!drive_root || drive_root[0] == L'\0') {
        return false;
    }
    ULARGE_INTEGER avail = {0}, total = {0}, free_b = {0};
    if (!GetDiskFreeSpaceExW(drive_root, &avail, &total, &free_b)) {
        return false;
    }
    if (out_free)  *out_free  = (uint64_t)avail.QuadPart;
    if (out_total) *out_total = (uint64_t)total.QuadPart;
    return true;
}

size_t dl_drives_enumerate(DL_DriveInfo *out_drives, size_t max_drives) {
    if (!out_drives || max_drives == 0) {
        return 0;
    }

    wchar_t sys_drive[8] = {0};
    GetEnvironmentVariableW(L"SystemDrive", sys_drive, 8);

    wchar_t buf[512];
    DWORD len = GetLogicalDriveStringsW((DWORD)(sizeof(buf) / sizeof(buf[0]) - 1), buf);
    if (len == 0 || len >= sizeof(buf) / sizeof(buf[0])) {
        return 0;
    }

    size_t count = 0;
    for (const wchar_t *p = buf; *p != L'\0' && count < max_drives; p += wcslen(p) + 1) {
        if (wcslen(p) < 3 || p[1] != L':' || p[2] != L'\\') {
            continue;
        }
        /* Strictly internal fixed drives only. */
        if (GetDriveTypeW(p) != DRIVE_FIXED) {
            continue;
        }
        if (is_external_bus_drive(p[0])) {
            continue;
        }

        DL_DriveInfo info;
        memset(&info, 0, sizeof(info));
        dl_wcs_copy(info.root, sizeof(info.root) / sizeof(info.root[0]), p);

        if (!dl_drive_get_space(info.root, &info.free_bytes, &info.total_bytes)) {
            continue;
        }

        GetVolumeInformationW(info.root,
                              info.label, (DWORD)(sizeof(info.label) / sizeof(info.label[0])),
                              NULL, NULL, NULL,
                              info.filesystem, (DWORD)(sizeof(info.filesystem) / sizeof(info.filesystem[0])));

        if (sys_drive[0] != L'\0') {
            info.is_system_drive =
                (CompareStringOrdinal(info.root, 1, sys_drive, 1, TRUE) == CSTR_EQUAL);
        }

        out_drives[count++] = info;
    }

    return count;
}

static bool exe_ieq(const wchar_t *a, const wchar_t *b) {
    return CompareStringOrdinal(a, -1, b, -1, TRUE) == CSTR_EQUAL;
}

uint32_t dl_detect_running_apps(void) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        return DL_APP_NONE;
    }

    uint32_t mask = DL_APP_NONE;
    PROCESSENTRY32W pe;
    pe.dwSize = sizeof(pe);

    if (Process32FirstW(snap, &pe)) {
        do {
            const wchar_t *exe = pe.szExeFile;
            if (exe_ieq(exe, L"chrome.exe")) {
                mask |= DL_APP_CHROME;
            } else if (exe_ieq(exe, L"msedge.exe")) {
                mask |= DL_APP_EDGE;
            } else if (exe_ieq(exe, L"firefox.exe")) {
                mask |= DL_APP_FIREFOX;
            } else if (exe_ieq(exe, L"brave.exe")) {
                mask |= DL_APP_BRAVE;
            } else if (exe_ieq(exe, L"opera.exe") || exe_ieq(exe, L"opera_gx.exe")) {
                mask |= DL_APP_OPERA;
            } else if (exe_ieq(exe, L"vivaldi.exe")) {
                mask |= DL_APP_VIVALDI;
            } else if (exe_ieq(exe, L"discord.exe")) {
                mask |= DL_APP_DISCORD;
            } else if (exe_ieq(exe, L"steam.exe")) {
                mask |= DL_APP_STEAM;
            } else if (exe_ieq(exe, L"spotify.exe")) {
                mask |= DL_APP_SPOTIFY;
            } else if (exe_ieq(exe, L"ms-teams.exe") || exe_ieq(exe, L"teams.exe")) {
                mask |= DL_APP_TEAMS;
            } else if (exe_ieq(exe, L"slack.exe")) {
                mask |= DL_APP_SLACK;
            }
        } while (Process32NextW(snap, &pe));
    }

    CloseHandle(snap);
    return mask;
}

const wchar_t *dl_app_display_name(uint32_t app_flag) {
    switch (app_flag) {
        case DL_APP_CHROME:  return L"Chrome";
        case DL_APP_EDGE:    return L"Edge";
        case DL_APP_FIREFOX: return L"Firefox";
        case DL_APP_BRAVE:   return L"Brave";
        case DL_APP_OPERA:   return L"Opera";
        case DL_APP_VIVALDI: return L"Vivaldi";
        case DL_APP_DISCORD: return L"Discord";
        case DL_APP_STEAM:   return L"Steam";
        case DL_APP_SPOTIFY: return L"Spotify";
        case DL_APP_TEAMS:   return L"Teams";
        case DL_APP_SLACK:   return L"Slack";
        default:             return NULL;
    }
}

size_t dl_format_running_apps(uint32_t mask, wchar_t *out, size_t out_cap) {
    if (!out || out_cap == 0) {
        return 0;
    }
    out[0] = L'\0';
    if (mask == DL_APP_NONE) {
        return 0;
    }

    static const uint32_t kOrder[] = {
        DL_APP_CHROME, DL_APP_EDGE, DL_APP_FIREFOX, DL_APP_BRAVE,
        DL_APP_OPERA, DL_APP_VIVALDI, DL_APP_DISCORD, DL_APP_STEAM,
        DL_APP_SPOTIFY, DL_APP_TEAMS, DL_APP_SLACK
    };
    const size_t kCount = sizeof(kOrder) / sizeof(kOrder[0]);

    bool first = true;
    for (size_t i = 0; i < kCount; i++) {
        if (mask & kOrder[i]) {
            const wchar_t *name = dl_app_display_name(kOrder[i]);
            if (!name) {
                continue;
            }
            if (!first) {
                dl_wcs_append(out, out_cap, L" \x00B7 ");
            }
            dl_wcs_append(out, out_cap, name);
            first = false;
        }
    }
    return wcslen(out);
}

bool dl_is_elevated(void) {
    HANDLE token = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return false;
    }
    TOKEN_ELEVATION elev = {0};
    DWORD ret_len = 0;
    BOOL ok = GetTokenInformation(token, TokenElevation, &elev, sizeof(elev), &ret_len);
    CloseHandle(token);
    return ok && elev.TokenIsElevated != 0;
}
