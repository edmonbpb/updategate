// Scratch harness (not part of the repository): creates the app window hidden
// (never shown, no message loop, no writes) so the WM_CREATE annotation runs,
// then asks the MSAA default provider for the accessible names/roles of the
// painted regions. Checks the IAccPropServices annotations end to end.
#include <cstdio>
#include <string>
#include <windows.h>
#include <oleacc.h>
#include <gdiplus.h>
#include "ug_app_unit.h"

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

static void probe_app() {
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    GdiplusStartupInput input;
    ULONG_PTR token = 0;
    GdiplusStartup(&token, &input, nullptr);
    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = ui_proc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = L"UpdateGateWindow";
    RegisterClassExW(&wc);
    HWND hwnd = CreateWindowExW(0, L"UpdateGateWindow", L"UpdateGate", WS_POPUP, 0, 0, 720, 660, nullptr, nullptr,
                                wc.hInstance, nullptr);
    check(hwnd != nullptr, "the app window can be created hidden");
    if (!hwnd) return;
    std::printf("-- app accessible regions\n");
    region first = readable(hwnd, 1);
    std::printf("     child count hr=0x%08lx value=%ld\n", static_cast<unsigned long>(first.count_hr), first.count);
    std::printf("     note: regions are addressable by id, enumeration still needs a provider (count=%ld)\n", first.count);

    struct probe { int id; const wchar_t* want; const wchar_t* alt; };
    probe probes[] = {{1, L"غیرفعال کردن آپدیت‌ها", nullptr}, {2, L"فعال کردن آپدیت‌ها", nullptr},
                      {6, L"حذف سرویس نگهبان", L"نصب سرویس نگهبان"}, {7, L"اجرا در ورود", nullptr},
                      {3, L"کپی وضعیت", nullptr}, {4, L"بازکردن لاگ", nullptr}};
    for (const probe& p : probes) {
        region got = readable(hwnd, p.id);
        // The run-at-login label carries the current state, and the guard button's
        // caption follows whether the guard is installed; both depend on the machine
        // this harness runs on. The caption itself is what must be there.
        bool name_ok = p.id == 7 ? got.name.find(p.want) == 0
                                 : (got.name == p.want || (p.alt && got.name == p.alt));
        std::printf("     id %d name_hr=0x%08lx role=%ld chars=%zu\n", p.id,
                    static_cast<unsigned long>(got.name_hr), got.role, got.name.size());
        if (report)
            std::fprintf(report, "app id=%d role=%ld name=%s\n", p.id, got.role, utf8(got.name.c_str()).c_str());
        check(name_ok, "the annotated name is exposed");
        check(got.role == ROLE_SYSTEM_PUSHBUTTON, "the annotated role is a push button");
    }
    DestroyWindow(hwnd);
    GdiplusShutdown(token);
    CoUninitialize();
}

int main() {
    if (fopen_s(&report, "access-app.txt", "wb") != 0) report = nullptr;
    probe_app();
    if (report) std::fclose(report);
    std::printf("app accessibility harness: %d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}
