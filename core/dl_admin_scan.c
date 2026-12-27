#include "dl_admin_scan.h"

#include <winioctl.h>
#include <stdlib.h>
#include <string.h>

bool dl_mft_probe_volume(wchar_t drive_letter,
                         bool enumerate_entries,
                         const volatile LONG *cancel_flag,
                         DL_MftVolumeInfo *out_info) {
    if (!out_info) return false;
    memset(out_info, 0, sizeof(*out_info));

    wchar_t vol_path[16] = L"\\\\.\\X:";
    vol_path[4] = drive_letter;

    HANDLE h = CreateFileW(vol_path, GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        out_info->last_error = GetLastError();
        return false;
    }

    NTFS_VOLUME_DATA_BUFFER nvdb;
    memset(&nvdb, 0, sizeof(nvdb));
    DWORD ret = 0;
    if (!DeviceIoControl(h, FSCTL_GET_NTFS_VOLUME_DATA, NULL, 0,
                         &nvdb, sizeof(nvdb), &ret, NULL)) {
        out_info->last_error = GetLastError();
        CloseHandle(h);
        return false;
    }

    out_info->mft_available     = true;
    out_info->bytes_per_cluster = (uint64_t)nvdb.BytesPerCluster;
    out_info->mft_size_bytes    = (uint64_t)nvdb.MftValidDataLength.QuadPart;
    if (nvdb.BytesPerFileRecordSegment > 0) {
        out_info->total_records =
            out_info->mft_size_bytes / (uint64_t)nvdb.BytesPerFileRecordSegment;
    }

    if (enumerate_entries) {
        ULONGLONG t0 = GetTickCount64();
        const DWORD kBufSize = 64u * 1024u;
        BYTE *buf = (BYTE *)malloc(kBufSize);
        if (buf) {
            USN high_usn = 0x7FFFFFFFFFFFFFFFLL;
            USN_JOURNAL_DATA ujd;
            memset(&ujd, 0, sizeof(ujd));
            if (DeviceIoControl(h, FSCTL_QUERY_USN_JOURNAL, NULL, 0,
                                &ujd, sizeof(ujd), &ret, NULL)) {
                high_usn = ujd.NextUsn;
            }

            MFT_ENUM_DATA med;
            memset(&med, 0, sizeof(med));
            med.StartFileReferenceNumber = 0;
            med.LowUsn  = 0;
            med.HighUsn = high_usn;

            uint64_t entries = 0;
            for (;;) {
                if (cancel_flag &&
                    InterlockedCompareExchange((volatile LONG *)cancel_flag, 0, 0) != 0) {
                    break;
                }
                DWORD bytes_out = 0;
                if (!DeviceIoControl(h, FSCTL_ENUM_USN_DATA, &med, sizeof(med),
                                     buf, kBufSize, &bytes_out, NULL)) {
                    break;
                }
                if (bytes_out <= sizeof(DWORDLONG)) break;

                DWORD offset = sizeof(DWORDLONG);
                while (offset < bytes_out) {
                    const USN_RECORD *rec = (const USN_RECORD *)(buf + offset);
                    if (rec->RecordLength == 0) break;
                    entries++;
                    offset += rec->RecordLength;
                }
                med.StartFileReferenceNumber = *(const DWORDLONG *)buf;
            }
            free(buf);
            out_info->enumerated_entries = entries;
        }
        out_info->enum_duration_ms = (uint64_t)(GetTickCount64() - t0);
    }

    CloseHandle(h);
    return true;
}
