// language: C++, file: autostart.h, target: Windows 10/11 x64, MSVC
// The per-user "run at login" registration, in one place so the app's toggle and
// the installer write and remove exactly the same HKCU\...\Run value. This is a
// per-account, non-elevated registration; nothing here touches HKLM or a task.
#ifndef UG_AUTOSTART_H
#define UG_AUTOSTART_H

#include <windows.h>
#include <string>

namespace ug_autostart {

inline constexpr const wchar_t* k_run_key = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
inline constexpr const wchar_t* k_run_value = L"UpdateGate";
// Starting hidden in the notification area is what makes a login start useful;
// the app also accepts --tray when it is launched by hand.
inline constexpr const wchar_t* k_tray_argument = L"--tray";

inline std::wstring command_for(const std::wstring& exe_path) {
    return L"\"" + exe_path + L"\" " + k_tray_argument;
}

// Reads the value and returns its command. False when the value is absent, not a
// REG_SZ, or unreadable; `error` then carries the Win32 status.
inline bool read(HKEY root, const wchar_t* key_path, const wchar_t* value_name,
                 std::wstring& command, DWORD* error = nullptr) {
    command.clear();
    HKEY key = nullptr;
    LSTATUS status = RegOpenKeyExW(root, key_path, 0, KEY_QUERY_VALUE, &key);
    if (status != ERROR_SUCCESS) {
        if (error) *error = static_cast<DWORD>(status);
        return false;
    }
    DWORD type = 0;
    DWORD bytes = 0;
    status = RegQueryValueExW(key, value_name, nullptr, &type, nullptr, &bytes);
    if (status == ERROR_SUCCESS && type == REG_SZ && bytes >= sizeof(wchar_t) && bytes <= 4096) {
        std::wstring buffer(bytes / sizeof(wchar_t), L'\0');
        status = RegQueryValueExW(key, value_name, nullptr, &type,
                                  reinterpret_cast<LPBYTE>(buffer.data()), &bytes);
        if (status == ERROR_SUCCESS && type == REG_SZ) {
            buffer.resize(wcsnlen(buffer.c_str(), buffer.size()));
            command = buffer;
        } else if (status == ERROR_SUCCESS) {
            status = ERROR_INVALID_DATA;
        }
    } else if (status == ERROR_SUCCESS) {
        status = ERROR_INVALID_DATA;
    }
    RegCloseKey(key);
    if (command.empty()) {
        if (error) *error = static_cast<DWORD>(status);
        return false;
    }
    return true;
}

inline bool write(HKEY root, const wchar_t* key_path, const wchar_t* value_name,
                  const std::wstring& command, DWORD* error = nullptr) {
    HKEY key = nullptr;
    LSTATUS status = RegCreateKeyExW(root, key_path, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &key, nullptr);
    if (status != ERROR_SUCCESS) {
        if (error) *error = static_cast<DWORD>(status);
        return false;
    }
    status = RegSetValueExW(key, value_name, 0, REG_SZ,
                            reinterpret_cast<const BYTE*>(command.c_str()),
                            static_cast<DWORD>((command.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(key);
    if (status != ERROR_SUCCESS) {
        if (error) *error = static_cast<DWORD>(status);
        return false;
    }
    return true;
}

// Removing a value that is already absent counts as success.
inline bool remove(HKEY root, const wchar_t* key_path, const wchar_t* value_name,
                   DWORD* error = nullptr) {
    HKEY key = nullptr;
    LSTATUS status = RegOpenKeyExW(root, key_path, 0, KEY_SET_VALUE, &key);
    if (status == ERROR_FILE_NOT_FOUND) return true;
    if (status != ERROR_SUCCESS) {
        if (error) *error = static_cast<DWORD>(status);
        return false;
    }
    status = RegDeleteValueW(key, value_name);
    RegCloseKey(key);
    if (status == ERROR_FILE_NOT_FOUND) return true;
    if (status != ERROR_SUCCESS) {
        if (error) *error = static_cast<DWORD>(status);
        return false;
    }
    return true;
}

}  // namespace ug_autostart

#endif  // UG_AUTOSTART_H
