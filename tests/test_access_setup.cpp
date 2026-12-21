// Scratch harness (not part of the repository): creates the installer window
// hidden (never shown, no message loop, no writes) so WM_CREATE annotates the
// controls, then asks the MSAA default provider for their names/roles.
#include <cstdio>
#include <string>
#include <windows.h>
#include <oleacc.h>
#include <gdiplus.h>
#include "ug_setup_unit.h"

static const IID k_iid_accessible = {0x618736E0, 0x3C3D, 0x11CF,
                                     {0x81, 0x0C, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71}};

static int failures = 0;
static int checks = 0;
static FILE* report = nullptr;

static void check(bool ok, const char* what) {
    checks++;
    std::printf("%s %s\n", ok ? "ok  " : "FAIL", what);
    if (!ok) failures++;
}

static std::string utf8(const wchar_t* text) {
    if (!text || !*text) return std::string();
    int need = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
    std::string out(need > 0 ? need - 1 : 0, '\0');
    WideCharToMultiByte(CP_UTF8, 0, text, -1, out.data(), need, nullptr, nullptr);
    return out;
}

struct region {
    HRESULT count_hr = E_FAIL;
    long count = -1;
    HRESULT name_hr = E_FAIL;
    std::wstring name;
    long role = -1;
};

static region readable(HWND hwnd, int child_id) {
    region out;
    IAccessible* acc = nullptr;
    HRESULT hr = AccessibleObjectFromWindow(hwnd, static_cast<DWORD>(OBJID_CLIENT), k_iid_accessible,
                                           reinterpret_cast<void**>(&acc));
    if (FAILED(hr) || !acc) {
        out.count_hr = hr;
        return out;
    }
    out.count_hr = acc->get_accChildCount(&out.count);
    VARIANT child;
    VariantInit(&child);
    child.vt = VT_I4;
    child.lVal = child_id;
    VARIANT role;
    VariantInit(&role);
    acc->get_accRole(child, &role);
    out.role = role.vt == VT_I4 ? role.lVal : -1;
    VariantClear(&role);
    BSTR name = nullptr;
    out.name_hr = acc->get_accName(child, &name);
    if (name) {
        out.name.assign(name, SysStringLen(name));
        SysFreeString(name);
    }
    acc->Release();
    return out;
}

static void probe_setup() {
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    GdiplusStartupInput input;
    ULONG_PTR token = 0;
    GdiplusStartup(&token, &input, nullptr);
    WNDCLASSEXW wc = {sizeof(wc)};
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = proc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = L"UpdateGateSetup";
    RegisterClassExW(&wc);
    g_page = PAGE_OPTIONS;
    g_hwnd = CreateWindowExW(0, L"UpdateGateSetup", L"نصب UpdateGate", WS_POPUP, 0, 0, 640, 448, nullptr, nullptr,
                              wc.hInstance, nullptr);
    check(g_hwnd != nullptr, "the installer window can be created hidden");
    if (!g_hwnd) return;
    std::printf("-- installer accessible regions\n");
    region first = readable(g_hwnd, 1);
    std::printf("     child count hr=0x%08lx value=%ld\n", static_cast<unsigned long>(first.count_hr), first.count);
    std::printf("     note: regions are addressable by id, enumeration still needs a provider (count=%ld)\n", first.count);
    struct probe { int id; const wchar_t* want; long role; };
    probe probes[] = {{ID_CHK_SHORTCUT, L"ساخت شورتکات در منوی استارت", ROLE_SYSTEM_CHECKBUTTON},
                      {ID_CHK_SERVICE, L"نصب سرویس نگهبان برای محافظت دائمی", ROLE_SYSTEM_CHECKBUTTON},
                      {ID_CHK_RUN, L"اجرای برنامه بعد از نصب", ROLE_SYSTEM_CHECKBUTTON},
                      {ID_CHK_LOGIN, L"اجرا در ورود به ویندوز (در سینی)", ROLE_SYSTEM_CHECKBUTTON},
                      {ID_NEXT, L"نصب", ROLE_SYSTEM_PUSHBUTTON},
                      {ID_CANCEL, L"انصراف", ROLE_SYSTEM_PUSHBUTTON}};
    for (const probe& p : probes) {
        region got = readable(g_hwnd, p.id);
        bool name_ok = got.name == p.want;
        std::printf("     id %d name_hr=0x%08lx role=%ld chars=%zu\n", p.id,
                    static_cast<unsigned long>(got.name_hr), got.role, got.name.size());
        if (report)
            std::fprintf(report, "setup id=%d role=%ld name=%s\n", p.id, got.role, utf8(got.name.c_str()).c_str());
        check(name_ok, "the annotated wizard name is exposed");
        check(got.role == p.role, "the annotated wizard role is exposed");
    }
    region gone = readable(g_hwnd, ID_BROWSE);
    std::printf("     cleared id %d name_hr=0x%08lx chars=%zu role=%ld\n", ID_BROWSE,
                static_cast<unsigned long>(gone.name_hr), gone.name.size(), gone.role);
    check(gone.name.empty(), "a control that is not on the page carries no name");

    DestroyWindow(g_hwnd);
    GdiplusShutdown(token);
    CoUninitialize();
}

int main() {
    if (fopen_s(&report, "access-setup.txt", "wb") != 0) report = nullptr;
    probe_setup();
    if (report) std::fclose(report);
    std::printf("setup accessibility harness: %d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}
