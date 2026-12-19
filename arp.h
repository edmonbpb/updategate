// language: C++, file: arp.h, target: Windows 10/11 x64, MSVC
// The Add/Remove Programs entry in one place, so the installer and the harness
// build the same values the same way. 1.1.x had four defects here:
//   * NoModify/NoRepair were written as REG_DWORD from a std::wstring holding L"1",
//     so the registry got 0x00000031 and neither flag read as set;
//   * there was no EstimatedSize and no InstallDate;
//   * DisplayVersion was hard-coded ("1.0.0") instead of coming from version.h;
//   * a failed Uninstall.exe copy still produced an UninstallString pointing at a
//     file that does not exist.
// The key is passed in by the caller, which is what lets the harness write and
// read a throwaway HKCU key instead of the live HKLM entry.
//
// Verify by hand with:
//   reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\UpdateGate"
//   -> NoModify/NoRepair REG_DWORD 0x1, EstimatedSize REG_DWORD, InstallDate REG_SZ
#ifndef UG_ARP_H
#define UG_ARP_H
#include <windows.h>
#include <string>
#include <vector>

struct ug_arp_values {
    std::wstring display_name;
    std::wstring publisher;
    std::wstring version;  // APP_VER_STRING from version.h
    int version_major = 0;
    int version_minor = 0;
    std::wstring install_location;
    std::wstring display_icon;     // "C:\...\UpdateGate.exe,0"
    std::wstring uninstall_string; // empty when Uninstall.exe is missing
    DWORD estimated_kb = 0;
    std::wstring install_date; // YYYYMMDD, local time
    bool no_modify = true;
    bool no_repair = true;
};

inline std::wstring ug_arp_date(SYSTEMTIME local) {
    wchar_t buf[16] = {};
    swprintf_s(buf, L"%04u%02u%02u", (unsigned)local.wYear, (unsigned)local.wMonth, (unsigned)local.wDay);
    return buf;
}

inline std::wstring ug_arp_date_now() {
    SYSTEMTIME st = {};
    GetLocalTime(&st);
    return ug_arp_date(st);
}

// Sum of the files that actually exist, rounded up to whole kilobytes. Missing
// files are skipped: the entry describes what is installed, not what was planned.
// Returns false when none of the paths is a readable file.
inline bool ug_arp_estimated_kb(const std::vector<std::wstring>& files, DWORD& kb) {
    unsigned long long total = 0;
    bool any = false;
    for (const std::wstring& path : files) {
        WIN32_FILE_ATTRIBUTE_DATA data = {};
        if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &data)) continue;
        if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        total += (static_cast<unsigned long long>(data.nFileSizeHigh) << 32) + data.nFileSizeLow;
        any = true;
    }
    if (!any) {
        kb = 0;
        return false;
    }
    const unsigned long long rounded = (total + 1023ull) / 1024ull;
    kb = rounded > 0xFFFFFFFFull ? 0xFFFFFFFFu : static_cast<DWORD>(rounded);
    return true;
}

inline bool ug_arp_set_dword(HKEY key, const wchar_t* name, DWORD value) {
    return RegSetValueExW(key, name, 0, REG_DWORD, reinterpret_cast<const BYTE*>(&value),
                          static_cast<DWORD>(sizeof(value))) == ERROR_SUCCESS;
}

inline bool ug_arp_set_string(HKEY key, const wchar_t* name, const std::wstring& value) {
    return RegSetValueExW(key, name, 0, REG_SZ, reinterpret_cast<const BYTE*>(value.c_str()),
                          static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS;
}

inline bool ug_arp_delete(HKEY key, const wchar_t* name) {
    const LONG result = RegDeleteValueW(key, name);
    return result == ERROR_SUCCESS || result == ERROR_FILE_NOT_FOUND;
}

// Writes the entry under `subkey` of `root`. Values that do not apply are removed
// instead of left behind, so reinstalling over an older entry cannot inherit a
// command for a file that is gone. `why` receives the value that failed.
inline bool ug_arp_write(HKEY root, const wchar_t* subkey, const ug_arp_values& v, std::wstring* why) {
    HKEY key = nullptr;
    const LONG created = RegCreateKeyExW(root, subkey, 0, nullptr, REG_OPTION_NON_VOLATILE,
                                         KEY_SET_VALUE | KEY_QUERY_VALUE, nullptr, &key, nullptr);
    if (created != ERROR_SUCCESS) {
        if (why) {
            *why = std::wstring(L"opening ") + subkey + L" failed (error " + std::to_wstring(created) + L")";
        }
        return false;
    }
    bool ok = true;
    auto failed = [&](const wchar_t* name) {
        if (ok && why) {
            *why = std::wstring(L"writing ") + name + L" failed (error " + std::to_wstring(GetLastError()) + L")";
        }
        ok = false;
    };

    if (!ug_arp_set_string(key, L"DisplayName", v.display_name)) failed(L"DisplayName");
    if (!ug_arp_set_string(key, L"Publisher", v.publisher)) failed(L"Publisher");
    if (!ug_arp_set_string(key, L"DisplayVersion", v.version)) failed(L"DisplayVersion");
    if (!ug_arp_set_dword(key, L"VersionMajor", static_cast<DWORD>(v.version_major))) failed(L"VersionMajor");
    if (!ug_arp_set_dword(key, L"VersionMinor", static_cast<DWORD>(v.version_minor))) failed(L"VersionMinor");
    if (!ug_arp_set_string(key, L"InstallLocation", v.install_location)) failed(L"InstallLocation");
    if (!ug_arp_set_string(key, L"DisplayIcon", v.display_icon)) failed(L"DisplayIcon");

    if (v.estimated_kb > 0) {
        if (!ug_arp_set_dword(key, L"EstimatedSize", v.estimated_kb)) failed(L"EstimatedSize");
    } else if (!ug_arp_delete(key, L"EstimatedSize")) {
        failed(L"EstimatedSize");
    }
    if (!v.install_date.empty()) {
        if (!ug_arp_set_string(key, L"InstallDate", v.install_date)) failed(L"InstallDate");
    } else if (!ug_arp_delete(key, L"InstallDate")) {
        failed(L"InstallDate");
    }

    if (!v.uninstall_string.empty()) {
        if (!ug_arp_set_string(key, L"UninstallString", v.uninstall_string)) failed(L"UninstallString");
        if (!ug_arp_set_string(key, L"QuietUninstallString", v.uninstall_string)) failed(L"QuietUninstallString");
        if (!ug_arp_delete(key, L"NoRemove")) failed(L"NoRemove");
    } else {
        // A missing Uninstall.exe must not be referenced: no command at all, and
        // NoRemove so Add/Remove Programs does not offer one that cannot work.
        if (!ug_arp_delete(key, L"UninstallString")) failed(L"UninstallString");
        if (!ug_arp_delete(key, L"QuietUninstallString")) failed(L"QuietUninstallString");
        if (!ug_arp_set_dword(key, L"NoRemove", 1)) failed(L"NoRemove");
    }
    if (!ug_arp_set_dword(key, L"NoModify", v.no_modify ? 1u : 0u)) failed(L"NoModify");
    if (!ug_arp_set_dword(key, L"NoRepair", v.no_repair ? 1u : 0u)) failed(L"NoRepair");

    RegCloseKey(key);
    return ok;
}

inline bool ug_arp_get_dword(HKEY key, const wchar_t* name, DWORD& value) {
    DWORD type = 0;
    DWORD size = static_cast<DWORD>(sizeof(value));
    value = 0;
    if (RegQueryValueExW(key, name, nullptr, &type, reinterpret_cast<LPBYTE>(&value), &size) != ERROR_SUCCESS) {
        return false;
    }
    // A REG_DWORD written from a wide string is still a REG_DWORD; the size is what
    // tells a real 4-byte value from a string that happened to be four bytes long.
    return type == REG_DWORD && size == sizeof(DWORD);
}

inline bool ug_arp_get_string(HKEY key, const wchar_t* name, std::wstring& value) {
    DWORD type = 0;
    DWORD size = 0;
    if (RegQueryValueExW(key, name, nullptr, &type, nullptr, &size) != ERROR_SUCCESS) return false;
    if (type != REG_SZ && type != REG_EXPAND_SZ) return false;
    std::vector<wchar_t> buf(static_cast<size_t>(size) / sizeof(wchar_t) + 1, L'\0');
    if (RegQueryValueExW(key, name, nullptr, &type, reinterpret_cast<LPBYTE>(buf.data()), &size) != ERROR_SUCCESS) {
        return false;
    }
    value.assign(buf.data());
    return true;
}

inline bool ug_arp_value_exists(HKEY key, const wchar_t* name) {
    return RegQueryValueExW(key, name, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS;
}

// Reads the entry back and compares every value, including the types. This is what
// the installer runs after writing, so "the entry is there" is never assumed.
inline bool ug_arp_verify(HKEY root, const wchar_t* subkey, const ug_arp_values& v, std::wstring* why) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_QUERY_VALUE, &key) != ERROR_SUCCESS) {
        if (why) *why = L"the entry could not be opened";
        return false;
    }
    bool ok = true;
    auto bad = [&](const wchar_t* name, const wchar_t* what) {
        if (ok && why) *why = std::wstring(name) + L": " + what;
        ok = false;
    };
    auto want_string = [&](const wchar_t* name, const std::wstring& expected) {
        std::wstring got;
        if (!ug_arp_get_string(key, name, got)) bad(name, L"missing or not REG_SZ");
        else if (got != expected) bad(name, L"value does not match");
    };
    auto want_dword = [&](const wchar_t* name, DWORD expected) {
        DWORD got = 0;
        if (!ug_arp_get_dword(key, name, got)) bad(name, L"missing or not a 4-byte REG_DWORD");
        else if (got != expected) bad(name, L"value does not match");
    };

    want_string(L"DisplayName", v.display_name);
    want_string(L"Publisher", v.publisher);
    want_string(L"DisplayVersion", v.version);
    want_dword(L"VersionMajor", static_cast<DWORD>(v.version_major));
    want_dword(L"VersionMinor", static_cast<DWORD>(v.version_minor));
    want_string(L"InstallLocation", v.install_location);
    want_string(L"DisplayIcon", v.display_icon);
    if (v.estimated_kb > 0) {
        want_dword(L"EstimatedSize", v.estimated_kb);
    } else if (ug_arp_value_exists(key, L"EstimatedSize")) {
        bad(L"EstimatedSize", L"present although no file was measured");
    }
    if (!v.install_date.empty()) {
        want_string(L"InstallDate", v.install_date);
    } else if (ug_arp_value_exists(key, L"InstallDate")) {
        bad(L"InstallDate", L"present although no date was given");
    }
    if (!v.uninstall_string.empty()) {
        want_string(L"UninstallString", v.uninstall_string);
        want_string(L"QuietUninstallString", v.uninstall_string);
        if (ug_arp_value_exists(key, L"NoRemove")) bad(L"NoRemove", L"present although an uninstaller exists");
    } else {
        if (ug_arp_value_exists(key, L"UninstallString")) bad(L"UninstallString", L"present although the file is missing");
        if (ug_arp_value_exists(key, L"QuietUninstallString")) bad(L"QuietUninstallString", L"present although the file is missing");
        want_dword(L"NoRemove", 1);
    }
    want_dword(L"NoModify", v.no_modify ? 1u : 0u);
    want_dword(L"NoRepair", v.no_repair ? 1u : 0u);

    RegCloseKey(key);
    return ok;
}

inline bool ug_arp_remove(HKEY root, const wchar_t* subkey) {
    const LONG result = RegDeleteKeyW(root, subkey);
    return result == ERROR_SUCCESS || result == ERROR_FILE_NOT_FOUND;
}

#endif // UG_ARP_H
