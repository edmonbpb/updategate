// Accessible names for the controls these programs paint themselves.
//
// Both programs draw their buttons with GDI+ on one window instead of creating
// real controls, so assistive technology had nothing to announce. This header
// annotates the painted regions as MSAA simple elements (a name and a role per
// region) through the documented IAccPropServices annotation API, which the
// window's default accessibility provider exposes to MSAA clients and, through
// the MSAA-to-UIA bridge, to UIA clients. It is deliberately not a custom
// IAccessible implementation: no hit-test tree, no focus tracking, no children
// beyond the annotated regions.
#pragma once
#include <windows.h>
#include <oleacc.h>
#pragma comment(lib, "oleacc.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "uuid.lib")

struct ug_acc_region {
    int child_id;       // 1-based id among the window's accessible children
    const wchar_t* name;
    long role;          // ROLE_SYSTEM_PUSHBUTTON, ROLE_SYSTEM_CHECKBUTTON, ...
};

// GUIDs from oleacc.h, defined here so the TU does not need initguid.h (which
// would instantiate every GUID of every header the TU includes).
static const CLSID k_ug_accprop_clsid = {0xb5f8350b, 0x0548, 0x48b1,
                                         {0xa6, 0xee, 0x88, 0xbd, 0x00, 0xb4, 0xa5, 0xe7}};
static const IID k_ug_accprop_iid = {0x6e26e776, 0x04f0, 0x495d,
                                     {0x80, 0xe4, 0x33, 0x30, 0x35, 0x2e, 0x31, 0x69}};
static const MSAAPROPID k_ug_prop_name = {0x608d3df8, 0x8128, 0x4aa7,
                                          {0xa4, 0x28, 0xf5, 0x5e, 0x49, 0x26, 0x72, 0x91}};
static const MSAAPROPID k_ug_prop_role = {0xcb905ff2, 0x7bd1, 0x4c05,
                                          {0xb3, 0xc8, 0xe6, 0xc2, 0x41, 0x36, 0x4d, 0x70}};

static IAccPropServices* g_ug_accprop = nullptr;

static bool ug_acc_available() {
    if (g_ug_accprop) return true;
    IAccPropServices* svc = nullptr;
    if (FAILED(CoCreateInstance(k_ug_accprop_clsid, nullptr, CLSCTX_INPROC_SERVER, k_ug_accprop_iid,
                                 reinterpret_cast<void**>(&svc))) || !svc)
        return false;
    g_ug_accprop = svc;
    return true;
}

// Names (and roles) the given regions of this window. Regions are addressed by
// the same 1-based ids the accessibility client sees, so callers can keep the
// ids they already use for hit testing. Returns false when the annotation API
// is unavailable; painting and input never depend on it.
static bool ug_acc_annotate(HWND hwnd, const ug_acc_region* regions, int count) {
    if (!hwnd || !regions || count <= 0) return false;
    if (!ug_acc_available()) return false;
    bool ok = true;
    for (int i = 0; i < count; i++) {
        const ug_acc_region& r = regions[i];
        if (!r.name || !*r.name) {
            // A region that is not on screen clears its annotation, so a page
            // change never leaves a stale name behind for a vanished control.
            MSAAPROPID props[2] = {k_ug_prop_name, k_ug_prop_role};
            g_ug_accprop->ClearHwndProps(hwnd, static_cast<DWORD>(OBJID_CLIENT), static_cast<DWORD>(r.child_id),
                                         props, 2);
            continue;
        }
        if (FAILED(g_ug_accprop->SetHwndPropStr(hwnd, static_cast<DWORD>(OBJID_CLIENT), static_cast<DWORD>(r.child_id),
                                               k_ug_prop_name, r.name)))
            ok = false;
        VARIANT role;
        VariantInit(&role);
        role.vt = VT_I4;
        role.lVal = r.role;
        if (FAILED(g_ug_accprop->SetHwndProp(hwnd, static_cast<DWORD>(OBJID_CLIENT), static_cast<DWORD>(r.child_id),
                                            k_ug_prop_role, role)))
            ok = false;
        VariantClear(&role);
    }
    if (ok) {
        HWND root = GetAncestor(hwnd, GA_ROOT);
        NotifyWinEvent(EVENT_OBJECT_NAMECHANGE, root ? root : hwnd, OBJID_CLIENT, CHILDID_SELF);
    }
    return ok;
}

static void ug_acc_shutdown() {
    if (!g_ug_accprop) return;
    g_ug_accprop->Release();
    g_ug_accprop = nullptr;
}
