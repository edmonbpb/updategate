// language: C++, file: aclcheck.h, target: Windows 10/11 x64, MSVC
// Security helpers shared by the installer (setup.cpp) and the app (updategate.cpp):
//
//  * install-path review - a LocalSystem service must not run a binary that a
//    standard user can replace. A directory is "open" when it, or any directory
//    above it up to the volume root, grants a write-class right to a principal
//    other than SYSTEM, Administrators or TrustedInstaller.
//  * state folder ACL - C:\ProgramData\UpdateGate holds the mode, the restore
//    snapshot and the status the SYSTEM service trusts, so it is created with an
//    explicit protected DACL (SYSTEM and Administrators full, BUILTIN\Users read)
//    and verified/rebuilt whenever the process starts.
//  * name allowlists - task and service names read from the state folder reach
//    schtasks.exe and the SCM as SYSTEM, so they are filtered against the exact
//    shape Windows Update uses before any command line is built.
//
// Policy for the DACL review (fail closed):
//   - an absent DACL means everyone has full control -> open;
//   - a DACL that cannot be read -> open;
//   - inherit-only ACEs are ignored, they do not apply to the object itself;
//   - only allow ACEs can grant access; deny/audit/reference ACEs are skipped;
//   - the install folder itself must not grant any write-class right (data,
//     append, extended attributes, attributes, delete, delete-child, WRITE_DAC,
//     WRITE_OWNER) to an untrusted principal;
//   - every folder above it must not let one replace that folder: delete,
//     delete-child, WRITE_DAC or WRITE_OWNER. Creation rights are excluded there
//     because they cannot replace a folder that already exists, and a stock
//     Windows volume root grants "Authenticated Users:(AD)";
//   - any allow ACE holding a write-class right whose SID is not one of
//     SYSTEM / BUILTIN\Administrators / NT SERVICE\TrustedInstaller is open, so
//     an unknown group that happens to be weak is not silently trusted.
//
// Verify by hand with:
//   icacls "C:\Program Files\UpdateGate"           -> only SYSTEM/Administrators write
//   icacls "C:\ProgramData\UpdateGate"             -> (P) protected, Users:(OI)(CI)(RX)
#ifndef UG_ACLCHECK_H
#define UG_ACLCHECK_H

#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <cwchar>
#include <string>

// Write-class access: anything that lets a principal modify, replace or take
// control of the object itself. Applied to the install folder.
#define UG_WRITE_ACCESS                                                                                       \
    (FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES | DELETE | FILE_DELETE_CHILD | \
     WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL)

// Access that lets a principal replace or control a folder below an ancestor:
// removing the entry (DELETE / delete-child) or rewriting its owner and DACL.
// Creation rights alone are not enough, because an existing folder cannot be
// replaced by creating it again. A stock Windows volume root grants
// "Authenticated Users:(AD)" for exactly that reason and must stay acceptable.
#define UG_REPLACE_ACCESS (DELETE | FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER | GENERIC_ALL)

// Explicit DACL for the state folder: protected (P), no inheritance, SYSTEM and
// Administrators full control, BUILTIN\Users read and execute.
#define UG_DATA_DIR_SDDL L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)"

enum ug_path_verdict {
    UG_PATH_OK = 0,
    UG_PATH_USER_WRITABLE,
    UG_PATH_REPARSE_POINT,
    UG_PATH_UNREADABLE,
    UG_PATH_INVALID
};

// A principal may hold write access: SYSTEM, BUILTIN\Administrators, or the
// TrustedInstaller service (S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464).
inline bool ug_sid_is_trusted(PSID sid) {
    if (!sid) return false;
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    PSID system_sid = nullptr;
    PSID admins_sid = nullptr;
    PSID installer_sid = nullptr;
    bool trusted = false;
    if (AllocateAndInitializeSid(&nt, 1, SECURITY_LOCAL_SYSTEM_RID, 0, 0, 0, 0, 0, 0, 0, &system_sid) &&
        AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0,
                                 &admins_sid) &&
        AllocateAndInitializeSid(&nt, 6, SECURITY_SERVICE_ID_BASE_RID, 956008885UL, 3418522649UL, 1831038044UL,
                                 1853292631UL, 2271478464UL, 0, 0, &installer_sid)) {
        trusted = EqualSid(sid, system_sid) || EqualSid(sid, admins_sid) || EqualSid(sid, installer_sid);
    }
    if (system_sid) FreeSid(system_sid);
    if (admins_sid) FreeSid(admins_sid);
    if (installer_sid) FreeSid(installer_sid);
    return trusted;
}

// True when the DACL lets a principal other than the trusted three hold one of the
// given rights. A missing or unreadable DACL counts as open.
inline bool ug_dacl_has_untrusted_write(PACL dacl, ACCESS_MASK rights = UG_WRITE_ACCESS) {
    if (!dacl) return true;
    for (WORD i = 0; i < dacl->AceCount; ++i) {
        LPVOID raw = nullptr;
        if (!GetAce(dacl, i, &raw) || !raw) return true;
        const ACE_HEADER* header = static_cast<const ACE_HEADER*>(raw);
        if ((header->AceFlags & INHERIT_ONLY_ACE) != 0) continue;
        ACCESS_MASK mask = 0;
        PSID sid = nullptr;
        if (header->AceType == ACCESS_ALLOWED_ACE_TYPE) {
            const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(raw);
            mask = ace->Mask;
            sid = reinterpret_cast<PSID>(const_cast<DWORD*>(&ace->SidStart));
        } else if (header->AceType == ACCESS_ALLOWED_OBJECT_ACE_TYPE) {
            const auto* ace = static_cast<const ACCESS_ALLOWED_OBJECT_ACE*>(raw);
            mask = ace->Mask;
            BYTE* sid_bytes = reinterpret_cast<BYTE*>(const_cast<GUID*>(&ace->ObjectType));
            if ((ace->Flags & ACE_OBJECT_TYPE_PRESENT) != 0) sid_bytes += sizeof(GUID);
            if ((ace->Flags & ACE_INHERITED_OBJECT_TYPE_PRESENT) != 0) sid_bytes += sizeof(GUID);
            sid = reinterpret_cast<PSID>(sid_bytes);
        } else {
            continue;  // deny, audit, alarm and reference ACEs grant nothing
        }
        if ((mask & rights) != 0 && !ug_sid_is_trusted(sid)) return true;
    }
    return false;
}

// Reviews one directory: must exist, must not be a reparse point, and its DACL
// must not grant write-class access to an untrusted principal.
inline ug_path_verdict ug_review_directory(const std::wstring& dir, ACCESS_MASK rights = UG_WRITE_ACCESS) {
    const DWORD attrs = GetFileAttributesW(dir.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) return UG_PATH_UNREADABLE;
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return UG_PATH_REPARSE_POINT;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    const DWORD err = GetNamedSecurityInfoW(const_cast<LPWSTR>(dir.c_str()), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                            nullptr, nullptr, &dacl, nullptr, &sd);
    ug_path_verdict verdict = UG_PATH_OK;
    if (err != ERROR_SUCCESS) {
        verdict = UG_PATH_UNREADABLE;
    } else if (ug_dacl_has_untrusted_write(dacl, rights)) {
        verdict = UG_PATH_USER_WRITABLE;
    }
    if (sd) LocalFree(sd);
    return verdict;
}

// Reviews the install directory and every existing directory above it up to the
// volume root, so a locked install folder below an open parent (where anyone can
// delete or replace it) is refused as well. UNC and \\?\ paths are refused: there
// is no volume root to walk to on them.
inline ug_path_verdict ug_review_install_path(const std::wstring& dir) {
    if (dir.empty()) return UG_PATH_INVALID;
    if (dir.size() > 1 && dir[0] == L'\\' && dir[1] == L'\\') return UG_PATH_INVALID;
    wchar_t full[MAX_PATH] = {};
    if (GetFullPathNameW(dir.c_str(), MAX_PATH, full, nullptr) == 0) return UG_PATH_INVALID;
    std::wstring path(full);
    if (path.size() < 3 || path[1] != L':') return UG_PATH_INVALID;
    while (path.size() > 3 && path.back() == L'\\') path.pop_back();

    // The install folder may not exist yet: start at the nearest existing ancestor.
    while (GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES) {
        const size_t slash = path.find_last_of(L'\\');
        if (slash == std::wstring::npos || slash < 2) return UG_PATH_INVALID;
        path.resize(slash);
        if (path.size() == 2 && path[1] == L':') path += L'\\';  // keep the "C:\" form
    }
    bool leaf = true;
    for (;;) {
        const ug_path_verdict verdict = ug_review_directory(path, leaf ? UG_WRITE_ACCESS : UG_REPLACE_ACCESS);
        if (verdict != UG_PATH_OK) return verdict;
        leaf = false;
        if (path.size() <= 3) break;  // "C:\"
        const size_t slash = path.find_last_of(L'\\');
        if (slash == std::wstring::npos || slash < 2) break;
        path.resize(slash);
        if (path.size() == 2 && path[1] == L':') path += L'\\';
    }
    return UG_PATH_OK;
}

// True when the directory exists, is not a reparse point, has a protected DACL
// without untrusted write access, and is owned by a trusted principal (an
// untrusted owner could grant themselves write access at any moment).
inline bool ug_dir_acl_is_locked(const std::wstring& dir) {
    const DWORD attrs = GetFileAttributesW(dir.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) return false;
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return false;
    PACL dacl = nullptr;
    PSID owner = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (GetNamedSecurityInfoW(const_cast<LPWSTR>(dir.c_str()), SE_FILE_OBJECT,
                              DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION, &owner, nullptr, &dacl,
                              nullptr, &sd) != ERROR_SUCCESS)
        return false;
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    const bool protected_dacl =
        GetSecurityDescriptorControl(sd, &control, &revision) && (control & SE_DACL_PROTECTED) != 0;
    const bool locked = protected_dacl && !ug_dacl_has_untrusted_write(dacl) && ug_sid_is_trusted(owner);
    LocalFree(sd);
    return locked;
}

// True when the directory is owned by SYSTEM, Administrators or TrustedInstaller.
// An untrusted owner can rewrite the DACL at will, so such a folder never counts
// as locked, and repairing it needs the ownership claim together with the DACL.
inline bool ug_dir_owner_is_trusted(const std::wstring& dir) {
    PSID owner = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (GetNamedSecurityInfoW(const_cast<LPWSTR>(dir.c_str()), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &owner,
                              nullptr, nullptr, nullptr, &sd) != ERROR_SUCCESS)
        return false;
    const bool trusted = ug_sid_is_trusted(owner);
    LocalFree(sd);
    return trusted;
}

// Enables one privilege in the current token (used before taking ownership).
inline bool ug_enable_privilege(const wchar_t* name) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) return false;
    LUID luid = {};
    bool ok = false;
    if (LookupPrivilegeValueW(nullptr, name, &luid)) {
        TOKEN_PRIVILEGES privileges = {};
        privileges.PrivilegeCount = 1;
        privileges.Privileges[0].Luid = luid;
        privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = AdjustTokenPrivileges(token, FALSE, &privileges, sizeof(privileges), nullptr, nullptr) != FALSE &&
             GetLastError() != ERROR_NOT_ALL_ASSIGNED;
    }
    CloseHandle(token);
    return ok;
}

// Applies UG_DATA_DIR_SDDL to an existing directory, optionally also claiming
// ownership for Administrators first (needs SeRestorePrivilege, which elevated
// process tokens hold). Returns true when the DACL call itself succeeded.
inline bool ug_set_data_dir_dacl(const std::wstring& dir, bool claim_owner) {
    if (dir.empty()) return false;
    const DWORD attrs = GetFileAttributesW(dir.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return false;
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(UG_DATA_DIR_SDDL, SDDL_REVISION_1, &sd, nullptr))
        return false;
    BOOL present = FALSE;
    BOOL defaulted = FALSE;
    PACL dacl = nullptr;
    const bool have_dacl = GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) && present && dacl;
    if (!have_dacl) {
        LocalFree(sd);
        return false;
    }
    PSID admins = nullptr;
    if (claim_owner) {
        SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
        AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0,
                                 &admins);
        ug_enable_privilege(SE_TAKE_OWNERSHIP_NAME);
        ug_enable_privilege(SE_RESTORE_NAME);
    }
    SECURITY_INFORMATION info = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
    if (admins) info |= OWNER_SECURITY_INFORMATION;
    const DWORD err = SetNamedSecurityInfoW(const_cast<LPWSTR>(dir.c_str()), SE_FILE_OBJECT, info, admins, nullptr,
                                            dacl, nullptr);
    if (admins) FreeSid(admins);
    LocalFree(sd);
    return err == ERROR_SUCCESS;
}

// Creates the directory with UG_DATA_DIR_SDDL when it is missing, then verifies
// the ACL and rebuilds it when a previous run (or another user) left it open.
// Returns false when the folder exists but cannot be locked down; callers fail
// closed, they never write restore state into an open folder.
inline bool ug_secure_data_dir(const std::wstring& dir) {
    if (dir.empty()) return false;
    const DWORD attrs = GetFileAttributesW(dir.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return false;
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        PSECURITY_DESCRIPTOR sd = nullptr;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(UG_DATA_DIR_SDDL, SDDL_REVISION_1, &sd, nullptr))
            return false;
        SECURITY_ATTRIBUTES sa = {sizeof(SECURITY_ATTRIBUTES), sd, FALSE};
        const BOOL created = CreateDirectoryW(dir.c_str(), &sa);
        const DWORD create_error = GetLastError();
        LocalFree(sd);
        if (!created && create_error != ERROR_ALREADY_EXISTS) return false;
    }
    if (ug_dir_acl_is_locked(dir)) return true;
    // The DACL may be open, inherited, or unreadable. Rebuild it, and claim
    // ownership in the same call when the owner is not one of the trusted three:
    // a DACL reset alone would leave a folder its owner can reopen, and a caller
    // without the needed privilege should leave the folder untouched rather than
    // half-repaired.
    if (!ug_set_data_dir_dacl(dir, !ug_dir_owner_is_trusted(dir))) return false;
    return ug_dir_acl_is_locked(dir);
}

// Service names that reach the SCM or the Services registry key. Windows service
// names are limited to 256 characters; the gate only ever touches plain names.
inline bool ug_is_safe_service_name(const wchar_t* name) {
    if (!name || !*name) return false;
    const size_t len = std::wcslen(name);
    if (len > 128) return false;
    for (size_t i = 0; i < len; ++i) {
        const wchar_t c = name[i];
        const bool ok = (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z') || (c >= L'0' && c <= L'9') ||
                        c == L'_' || c == L'-' || c == L'.';
        if (!ok) return false;
    }
    return std::wcsstr(name, L"..") == nullptr;
}

// Task names that reach schtasks.exe. Only the three Windows Update task trees are
// touched, only characters that occur in real Windows Update task names are
// accepted, and no path component may be "." or "..".
inline bool ug_is_safe_task_name(const wchar_t* name) {
    static const wchar_t* k_roots[] = {
        L"\\Microsoft\\Windows\\UpdateOrchestrator\\",
        L"\\Microsoft\\Windows\\WindowsUpdate\\",
        L"\\Microsoft\\Windows\\WaaSMedic\\",
        L"\\Microsoft\\Windows\\InstallService\\",
    };
    if (!name || !*name) return false;
    const size_t len = std::wcslen(name);
    if (len > 240) return false;
    bool rooted = false;
    for (const wchar_t* root : k_roots) {
        const size_t root_len = std::wcslen(root);
        if (len > root_len && std::wcsncmp(name, root, root_len) == 0) {
            rooted = true;
            break;
        }
    }
    if (!rooted) return false;
    if (std::wcsstr(name, L"..") != nullptr) return false;
    for (size_t i = 0; i < len; ++i) {
        const wchar_t c = name[i];
        const bool ok = (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z') || (c >= L'0' && c <= L'9') ||
                        c == L' ' || c == L'-' || c == L'_' || c == L'.' || c == L'\\';
        if (!ok) return false;
        if (c == L'\\' && name[i + 1] == L'\\') return false;
    }
    const wchar_t last = name[len - 1];
    return last != L'\\' && last != L'.' && last != L' ';
}

#endif  // UG_ACLCHECK_H
