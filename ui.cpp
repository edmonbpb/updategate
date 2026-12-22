// language: C++, file: ui.cpp, target: Windows 10/11 x64, MSVC
// The window: layout, painting, hit testing, keyboard focus, accessibility
// annotations, the tray icon it owns and the log viewer it opens.
#include "ui.h"

#include "alert.h"
#include "autostart.h"
#include "confirm.h"
#include "elevation.h"
#include "engine.h"
#include "guard_service.h"
#include "log.h"
#include "log_window.h"
#include "proc.h"
#include "restore.h"
#include "state.h"
#include "tray.h"
#include "tray_click.h"
#include "ui_common.h"
#include "uiaccess.h"
#include "unique_handle.h"
#include "winupdate.h"

#include <commctrl.h>
#include <cstring>
#include <dwmapi.h>
#include <gdiplus.h>
#include <string>
#include <vector>
#include <windows.h>
#include <windowsx.h>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "comctl32.lib")

// The window no longer re-queries the SCM and rereads the whole log every two
// seconds: it takes the last status.ini published by the guard (see
// read_status_file) and falls back to one SCM pass only when that file is stale.
static const DWORD k_ui_refresh_ms = 5000;

// The alert poll runs whether the window is visible or in the tray: a partial state
// that outlives its settling time is exactly the case where nobody is looking at the
// window.
static const DWORD k_alert_poll_ms = 15000;

// The window cannot repaint while it waits for a verdict, so it keeps the short
// wait it always had; the command line waits the full budget and shows progress.
static const long long k_window_wait_s = 30;

// How long the unelevated window waits for the elevated child before it stops
// waiting. The child bounds itself with --wait, so this is only the net under a
// child that hangs; the child is never killed, because it may be mid-transition.
static const DWORD k_elevation_timeout_ms = 300000;

// The window's own size in logical pixels, and the two sizes the layout is written
// against: the narrow-window padding breakpoint and the tooltip's wrap width.
static const float k_window_w = 720;
static const float k_window_h = 660;
static const float k_narrow_w = 680;
static const float k_tooltip_max_w = 520;

// How much of guard.log the window reads for its last-event row, and how much of a
// line it shows before truncating it.
static const DWORD k_log_tail_bytes = 4096;
static const size_t k_detail_max = 360;
static const size_t k_note_max = 108;
static const size_t k_alert_max = 96;

// ---------------------------------------------------------------- UI (custom drawn)

using namespace Gdiplus;

// Posted by the tray icon's callback message and by a second instance that wants
// the running window back.
#define WM_SHOW_APP (WM_APP + 11)


// ---------------------------------------------------------------- run at login

static bool autostart_registered() {
    std::wstring command;
    return ug_autostart::read(HKEY_CURRENT_USER, ug_autostart::k_run_key, ug_autostart::k_run_value, command);
}

static bool autostart_set(bool enabled, std::wstring& why) {
    DWORD error = 0;
    const bool ok = enabled
        ? ug_autostart::write(HKEY_CURRENT_USER, ug_autostart::k_run_key, ug_autostart::k_run_value,
                              ug_autostart::command_for(g_exe_path), &error)
        : ug_autostart::remove(HKEY_CURRENT_USER, ug_autostart::k_run_key, ug_autostart::k_run_value, &error);
    if (!ok) {
        wchar_t buf[64];
        swprintf_s(buf, L"registry error %lu", error);
        why = buf;
    }
    return ok;
}


static ULONG_PTR g_gdi_token = 0;
static float g_scale = 1.0f;

// The elevated operation in flight, if any. The window paints it, the timer's
// signature includes it, and a second click while it is busy is ignored: the
// operation is one at a time, and the window never claims a transition it has not
// seen the end of.
static ug_elevation::pending_op g_pending;

namespace ui {

struct svc_state {
    DWORD start = SERVICE_NO_CHANGE;
    DWORD state = 0;
    bool state_known = false;
    bool ok = false;
};

struct model {
    gate_mode mode = gate_mode::allowed;
    gate_mode intent = gate_mode::allowed;
    svc_state wu, uso, medic;
    int tasks_disabled = 0;
    int tasks_total = 0;
    long long tasks_measured_at = 0;
    bool tasks_stale = true;      // status.ini says the numbers are not a measurement
    bool tasks_fresh = false;     // ...and the measurement is recent enough to show as current
    bool medic_protected = false; // WaaSMedicSvc is launch-protected, so it stays disabled
    // The items behind a partial mode, and the alert episode the guard opened when
    // the partial state outlived its settling time.
    std::vector<std::wstring> mode_items;
    bool alert = false;
    long long alert_since = 0;
    std::vector<std::wstring> alert_items;
    bool guard_installed = false;
    bool guard_running = false;
    bool autostart = false;
    bool has_result = false;
    bool last_ok = true;
    bool last_pending = false;  // the last operation is still running in the guard
    bool last_cancelled = false;  // the person dismissed the UAC prompt; nothing ran
    std::vector<std::wstring> notes;
    std::wstring clock;
    std::wstring last_log;
    std::wstring last_intervention;
};

// The palette and the drawing primitives are shared with the installer wizard; see
// ui_common.h. These adapters keep the call sites in this file reading in logical
// pixels, with this window's own display scale.
using ug_ui::k_amber;
using ug_ui::k_amber_soft;
using ug_ui::k_bg;
using ug_ui::k_blue;
using ug_ui::k_border;
using ug_ui::k_card;
using ug_ui::k_card_alt;
using ug_ui::k_dim;
using ug_ui::k_dim_a;
using ug_ui::k_green;
using ug_ui::k_red;
using ug_ui::k_sub;
using ug_ui::k_text;
using ug_ui::round_rect;
using ug_ui::fill_round;

static float S(float v) { return ug_ui::scale_px(v, g_scale); }
static RectF R(float x, float y, float w, float h) { return ug_ui::scaled_rect(x, y, w, h, g_scale); }

static void label(Graphics& g, const std::wstring& text, const RectF& r, float size, const Color& color,
                  bool bold = false, bool rtl = false, StringAlignment align = StringAlignmentNear) {
    ug_ui::label(g, text, r, size, g_scale, color, bold, rtl, align);
}

static void dot(Graphics& g, float x, float y, float radius, const Color& color) {
    ug_ui::dot(g, x, y, radius, g_scale, color);
}

// The window does not enumerate tasks on every repaint (one full schtasks pass took
// 2.6 s on the machine this was measured on), so it shows the counters the guard or
// the last operation published, together with their age (see evaluate_counters).

// Everything the window shows is derived from one snapshot instead of being read
// piecemeal: `status` carries the counters and, while fresh, the service start
// types; `live` carries whatever the SCM had to answer. Pure, so a harness can
// feed it fresh, stale and missing files without touching the machine.
static void derive_model(model& m, gate_mode intent, const status_file& status,
                         const scm_snapshot& live, bool status_fresh, long long now) {
    m.intent = intent;
    m.tasks_disabled = status.counters.disabled;
    m.tasks_total = status.counters.total;
    m.tasks_measured_at = status.counters.measured_at;
    m.tasks_stale = status.counters.stale || status.counters.measured_at == 0;
    const counter_view counters =
        evaluate_counters(m.tasks_total, m.tasks_stale, m.tasks_measured_at, now);
    m.tasks_fresh = counters.fresh;
    // Beyond the usable window the counters no longer decide what the machine is doing.
    const bool counters_usable = counters.usable;

    svc_state* rows[k_gated_service_count] = {&m.wu, &m.uso, &m.medic};
    for (int i = 0; i < k_gated_service_count; i++) {
        svc_state& row = *rows[i];
        row.start = 0;
        row.state = 0;
        row.state_known = false;
        row.ok = false;
        if (live.services_known[i]) {
            row.start = live.starts[i];
            // The same SCM pass read the running state, so it is shown as measured.
            row.state = live.states[i];
            row.state_known = true;
            row.ok = true;
        } else if (status_fresh && status.starts_known[i]) {
            row.start = status.starts[i];
            row.ok = true;
        }
    }

    bool services_known = m.wu.ok && m.uso.ok && m.medic.ok;
    // A launch-protected service cannot be re-enabled by anybody but Windows itself,
    // so its disabled state does not make the gate "partial" once everything else is
    // restored; it is reported on its own row instead.
    m.medic_protected = m.medic.ok && m.medic.start == SERVICE_DISABLED &&
                        (live.services_known[2] ? live.launch_level[2] != 0 : status.medic_protected);
    // The mode is the same measurement the guard publishes in status.ini and --status
    // prints: the service start types and the task states, never the intent. Only a
    // fresh measurement may claim the gate is closed, because a stale status.ini can
    // describe a machine whose guard stopped minutes ago.
    mode_input in;
    for (int i = 0; i < k_gated_service_count; i++) {
        const svc_state& row = *rows[i];
        in.known[i] = row.ok;
        in.starts[i] = row.start;
        in.launch_level[i] = live.services_known[i] ? live.launch_level[i]
                                                    : (i == k_gated_medic_index && status.medic_protected ? 1 : 0);
    }
    in.tasks_total = m.tasks_total;
    in.tasks_disabled = m.tasks_disabled;
    // The counters live in status.ini, so a stale file cannot lend them authority:
    // the window measures no tasks itself, and "we could not verify" is partial, not
    // a claim. --status measures live and says so.
    in.tasks_measured = counters.fresh && status_fresh;
    measured_mode measured;
    m.mode = measure_mode(in, measured);
    m.mode_items = measured.items;
    if (!m.has_result) {
        m.notes.clear();
        if (m.mode == gate_mode::partial) {
            m.notes = measured.reasons;
            if (m.notes.empty()) {
                if (!services_known) m.notes.push_back(L"service state could not be read");
                if (m.tasks_total == 0) m.notes.push_back(L"the task counters were never measured");
                else if (!counters_usable) m.notes.push_back(L"the task counters are stale; run --status to measure them");
                else if (!counters.fresh) m.notes.push_back(L"the task counters are old; run --status to measure them");
            }
            if (m.medic_protected && m.intent == gate_mode::allowed)
                m.notes.push_back(L"WaaSMedicSvc is launch-protected and stays disabled; Windows Update works without it");
        }
    }
    m.alert = status.alert && status.alert_since > 0;
    m.alert_since = status.alert_since;
    m.alert_items = status.alert_items;
    m.guard_installed = live.guard_installed;
    m.guard_running = live.guard_running;
}

// The alert strip, the clipboard report and the tray balloon make one statement:
// the measured state has stayed partial for more enforcement passes than the
// settling time allows. The guard keeps an episode open in status.ini until a pass
// observes the recovery, so between the recovery and that pass the file still says
// alert=1 while the measurement already reads blocked or allowed. Painting the strip
// on the flag alone put "the gate is locked" and "the state is still partial" in the
// same frame, so every alert surface asks this predicate instead: an episode is
// visible only while the measurement it describes is partial. Pure, so the harness
// can drive every combination of mode, flag and items without a window.
static bool alert_visible(const model& m) { return m.alert && m.mode == gate_mode::partial; }

// The one text an open episode shows, so the strip and the clipboard report cannot
// name different items. The balloon keeps its own prefix (it is a sentence, not a
// strip) but names the same items.
static std::wstring alert_line(const model& m) {
    std::wstring text = L"هشدار: وضعیت ناقص مانده — ";
    for (size_t i = 0; i < m.alert_items.size(); i++) {
        if (i) text += L"، ";
        text += m.alert_items[i];
    }
    if (m.alert_items.empty()) text += L"دلیل نامشخص";
    if (text.size() > k_alert_max) text = text.substr(0, k_alert_max - 3) + L"...";
    return text;
}

static void read_model(model& m) {
    const status_file status = read_status_file();
    const long long now = ug_now_seconds();
    const long long age = status.modified_at > 0 ? now - status.modified_at : -1;
    const bool status_fresh = status.present && age >= 0 && age <= k_status_fresh_s &&
                              status.starts_known[0] && status.starts_known[1] && status.starts_known[2];
    // One SCM pass for the guard always; for the services only when status.ini is
    // stale, incomplete, or its writer is not running to keep it current.
    const scm_snapshot live = query_scm_snapshot(!status_fresh);
    derive_model(m, read_mode(), status, live, status_fresh, now);
    m.autostart = autostart_registered();

    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t buf[32];
    swprintf_s(buf, L"%02u:%02u", st.wHour, st.wMinute);
    m.clock = buf;
    // Only the tail of the log is read, and only complete lines are shown, so a
    // repaint does not touch the whole file; the intervention counters need the
    // current log and one rotated file, because a count continues across rotation.
    m.last_log.clear();
    m.last_intervention.clear();
    m.last_log = last_complete_line(read_text_tail(data_path(L"guard.log"), k_log_tail_bytes));
    intervention last;
    if (last_intervention_in(read_text(data_path(L"guard.log")), last) ||
        last_intervention_in(read_text(data_path(L"guard.log.1")), last)) {
        m.last_intervention = last.kind + L" " + last.target + L" x" + std::to_wstring(last.count) +
                              (last.when.empty() ? L"" : L"  " + last.when);
    }
}

static std::wstring signature(const model& m) {
    wchar_t buf[300];
    const long long age_min = m.tasks_measured_at > 0 ? (ug_now_seconds() - m.tasks_measured_at) / 60 : -1;
    unsigned intervention_hash = 0;
    for (const wchar_t c : m.last_intervention) intervention_hash = intervention_hash * 31u + (unsigned)c;
    unsigned alert_hash = 0;
    for (const auto& item : m.alert_items) {
        for (const wchar_t c : item) alert_hash = alert_hash * 31u + (unsigned)c;
    }
    swprintf_s(buf, L"%d|%u|%u|%u|%d|%d|%d|%d|%s|%d|%d|%d|%d|%lld|%d|%d|%u|%d|%lld|%u|%d",
               (int)m.mode, m.wu.start, m.uso.start, m.medic.start,
               m.tasks_disabled, m.tasks_total, m.guard_installed ? 1 : 0, m.guard_running ? 1 : 0,
               m.clock.c_str(), m.wu.ok ? 1 : 0, (int)m.notes.size(), m.tasks_stale ? 1 : 0,
               m.medic_protected ? 1 : 0, age_min, m.autostart ? 1 : 0, m.last_pending ? 1 : 0,
               intervention_hash, alert_visible(m) ? 1 : 0, m.alert_since, alert_hash,
               (int)g_pending.p);
    return buf;
}

// Painted regions that accept input. The ids are shared by hit testing, the
// focus order and the accessibility annotations, so all three address the same
// control.
enum {
    id_none = 0,
    id_block = 1,
    id_allow = 2,
    id_copy = 3,
    id_log = 4,
    id_guard = 6,
    id_login = 7,
};

// Tab/arrow order: the two gate buttons, the guard action, the run-at-login
// toggle, then the two inspection actions in the last-event card.
static const int k_focus_ids[] = {id_block, id_allow, id_guard, id_login, id_copy, id_log};
static const int k_focus_count = 6;

static const float k_min_w = 600;   // logical px: two Persian button captions per row
// Every card at its own minimum height, plus the alert strip the banner needs.
static const float k_min_h = 656;

struct geometry {
    RectF hero, list, event, notes;
    RectF block, allow, guard_btn, login, copy, open_log;
};

// Everything is laid out in logical (96-DPI) pixels and only converted to device
// pixels while painting, so a resize and a DPI change move the same rectangles.
// Widths stretch with the window; heights do too, except the fixed header, hero
// and button rows. The notes card takes all remaining height, so the layout
// fills the window instead of leaving a dead strip at the bottom.
//
// `banner` reserves the alert strip inside the hero card and pushes everything
// below it down by the same 20 px, so the banner never covers a control and the
// minimum height still holds every card (k_min_h includes the strip).
static const float k_banner_shift = 20.0f;

static geometry layout(float w, float h, bool banner = false) {
    float pad = w < k_narrow_w ? 20.0f : 28.0f;
    float card_w = w - pad * 2;
    float gap = 12.0f;
    float bw = (card_w - gap) / 2;
    const float shift = banner ? k_banner_shift : 0.0f;
    geometry geo;
    geo.hero = RectF(pad, 74, card_w, 98 + shift);
    geo.block = RectF(pad, 184 + shift, bw, 56);
    geo.allow = RectF(pad + bw + gap, 184 + shift, bw, 56);
    geo.list = RectF(pad, 252 + shift, card_w, 128);
    geo.guard_btn = RectF(pad, 392 + shift, 170, 32);
    geo.login = RectF(pad + 182, 392 + shift, 196, 32);
    geo.event = RectF(pad, 428 + shift, card_w, 86);
    geo.copy = RectF(pad + card_w - 212, 445 + shift, 98, 30);
    geo.open_log = RectF(pad + card_w - 108, 445 + shift, 98, 30);
    float notes_h = h - (522 + shift) - 18;
    if (notes_h < 96) notes_h = 96;
    geo.notes = RectF(pad, 522 + shift, card_w, notes_h);
    return geo;
}

// The layout the window paints, derived from the model the same way the strip is:
// the banner's reserved height follows alert_visible, so a stale episode cannot
// shift the cards for a strip that is not drawn. Pure, so the harness can assert
// the geometry for every combination of mode and flag.
static geometry layout_for(float w, float h, const model& m) { return layout(w, h, alert_visible(m)); }

static RectF control_rect(const geometry& geo, int id) {
    switch (id) {
    case id_block: return geo.block;
    case id_allow: return geo.allow;
    case id_guard: return geo.guard_btn;
    case id_login: return geo.login;
    case id_copy: return geo.copy;
    case id_log: return geo.open_log;
    default: return RectF(0, 0, 0, 0);
    }
}

static int focus_index(int id) {
    for (int i = 0; i < k_focus_count; i++)
        if (k_focus_ids[i] == id) return i;
    return -1;
}

// Wraps around the focus order. An id outside the order (0 at startup, or a
// control that just disappeared) starts at the first control going forward and
// at the last one going backward, which is what a first Tab or Shift+Tab should
// do.
static int focus_move(int id, int delta) {
    int i = focus_index(id);
    if (i < 0) return delta >= 0 ? k_focus_ids[0] : k_focus_ids[k_focus_count - 1];
    int next = (i + delta) % k_focus_count;
    if (next < 0) next += k_focus_count;
    return k_focus_ids[next];
}

static int focus_first() { return k_focus_ids[0]; }
static int focus_last() { return k_focus_ids[k_focus_count - 1]; }

enum ui_event {
    event_none = 0,
    event_activate,
    event_hide,
};

struct key_result {
    int focus;
    ui_event event;
};

// The keyboard state machine: Tab/Shift+Tab and the arrows move the focus
// target, Enter/Space activate it, Escape hides the window back to the tray.
// Pure, so a harness can drive it without a window or any system state.
static key_result key_handle(int focus, UINT vk, bool shift, bool repeat) {
    key_result r = {focus, event_none};
    switch (vk) {
    case VK_TAB: r.focus = focus_move(focus, shift ? -1 : 1); break;
    case VK_LEFT:
    case VK_UP: r.focus = focus_move(focus, -1); break;
    case VK_RIGHT:
    case VK_DOWN: r.focus = focus_move(focus, 1); break;
    case VK_HOME: r.focus = focus_first(); break;
    case VK_END: r.focus = focus_last(); break;
    case VK_RETURN:
    case VK_SPACE:
        if (!repeat && focus != id_none) r.event = event_activate;
        break;
    case VK_ESCAPE: r.event = event_hide; break;
    default: break;
    }
    return r;
}

static const wchar_t* control_name(int id, const model& m) {
    switch (id) {
    case id_block: return L"غیرفعال کردن آپدیت‌ها";
    case id_allow: return L"فعال کردن آپدیت‌ها";
    case id_guard: return m.guard_installed ? L"حذف سرویس نگهبان" : L"نصب سرویس نگهبان";
    case id_login: return m.autostart ? L"اجرا در ورود: روشن" : L"اجرا در ورود: خاموش";
    case id_copy: return L"کپی وضعیت";
    case id_log: return L"بازکردن لاگ";
    default: return L"";
    }
}

static std::wstring start_phrase(const svc_state& s) {
    if (!s.ok) return L"ناشناخته";
    if (s.start == SERVICE_DISABLED) return L"غیرفعال";
    if (s.start == SERVICE_AUTO_START) return L"خودکار";
    if (s.start == SERVICE_DEMAND_START) return L"دستی";
    return L"دیگر";
}

static std::wstring state_phrase(const svc_state& s) {
    if (!s.ok) return L"ناشناخته";
    if (s.state == SERVICE_RUNNING) return L"در حال اجرا";
    if (s.state == SERVICE_STOPPED) return L"متوقف";
    return L"در حال تغییر";
}

static std::wstring tasks_line(const model& m) {
    if (m.tasks_total <= 0) return L"آمار تسک‌ها هنوز خوانده نشده است";
    std::wstring text = std::to_wstring(m.tasks_disabled) + L" از " + std::to_wstring(m.tasks_total) +
                        L" تسک غیرفعال";
    if (m.tasks_fresh) {
        long long minutes = 0;
        if (m.tasks_measured_at > 0) {
            minutes = (ug_now_seconds() - m.tasks_measured_at) / 60;
            if (minutes < 0) minutes = 0;
        }
        text += minutes <= 0 ? L" — همین حالا سنجیده شد"
                             : L" — سنجیده‌شده " + std::to_wstring(minutes) + L" دقیقه پیش";
    } else {
        text += L" — این آمار کهنه است";
    }
    return text;
}

// The text the "copy status" action puts on the clipboard: exactly what the
// window shows, with the full last event and the log path, built from the model
// it already has instead of running a fresh task sweep on the UI thread.
static std::wstring status_text(const model& m) {
    const wchar_t* mode_fa = m.mode == gate_mode::blocked ? L"قفل" :
                             m.mode == gate_mode::allowed ? L"آزاد" : L"ناقص";
    std::wstring out = L"UpdateGate — وضعیت\r\n";
    out += L"حالت: " + std::wstring(mode_fa) + L"\r\n";
    if (alert_visible(m)) out += alert_line(m) + L"\r\n";
    const svc_state* rows[k_gated_service_count] = {&m.wu, &m.uso, &m.medic};
    for (int i = 0; i < k_gated_service_count; i++) {
        out += std::wstring(gated_service(i)) + L": " + start_phrase(*rows[i]) + L" / " + state_phrase(*rows[i]);
        if (i == k_gated_medic_index && m.medic_protected) out += L" (محافظت‌شده)";
        out += L"\r\n";
    }
    out += L"تسک‌ها: " + tasks_line(m) + L"\r\n";
    out += L"نگهبان: " + (m.guard_running ? std::wstring(L"نصب و در حال اجرا") :
                          m.guard_installed ? std::wstring(L"نصب، اجرا نمی‌شود") : std::wstring(L"نصب نیست")) +
           L"\r\n";
    out += L"آخرین رویداد: " + (m.last_log.empty() ? std::wstring(L"ثبت نشده") : m.last_log) + L"\r\n";
    out += L"لاگ: " + data_path(L"guard.log") + L"\r\n";
    return out;
}

static void focus_ring(Graphics& g, const RectF& r) { ug_ui::focus_ring(g, r, 15, g_scale, k_blue); }

static void draw(Graphics& g, float w, float h, const model& m, int hover, int focus, ug_confirm_action confirm) {
    g.Clear(k_bg);
    g.SetSmoothingMode(SmoothingModeAntiAlias);
    g.SetTextRenderingHint(TextRenderingHintClearTypeGridFit);

    float pad = w < k_narrow_w ? 20.0f : 28.0f;
    float card_w = w - pad * 2;
    geometry geo = layout_for(w, h, m);
    bool locked = m.mode == gate_mode::blocked;
    bool open = m.mode == gate_mode::allowed;

    label(g, L"UpdateGate", R(pad, 14, 300, 36), 25, k_text, true);
    label(g, L"کنترل آپدیت ویندوز", R(pad, 50, card_w, 18), 12, k_sub, false, true);

    RectF hero = R(geo.hero.X, geo.hero.Y, geo.hero.Width, geo.hero.Height);
    fill_round(g, hero, 12 * g_scale, k_card, k_border);
    const wchar_t* hero_title = locked ? L"آپدیت‌های ویندوز قفل است" :
                                open ? L"آپدیت‌های ویندوز باز است" :
                                (m.has_result && !m.last_ok && !m.last_cancelled) ? L"عملیات کامل نشد" :
                                (m.intent == gate_mode::allowed ? L"بخشی از آپدیت‌ها غیرفعال است" : L"قفل به‌طور کامل اعمال نشد");
    const wchar_t* hero_body = locked ? L"ویندوز نمی‌تواند به‌روزرسانی نصب کند. برای اجازه دادن، دکمه‌ی سبز را بزن." :
                               open ? L"ویندوز می‌تواند به‌روزرسانی نصب کند. برای بستن، دکمه‌ی قرمز را بزن." :
                               L"وضعیت ناقص است؛ بخشی از سرویس‌ها یا تسک‌های آپدیت در وضعیت مورد انتظار نیستند.";
    Color hero_color = locked ? k_red : open ? k_green : k_amber;
    label(g, hero_title, R(pad + 24, geo.hero.Y + 22, card_w - 48, 32), 20, hero_color, true, true);
    label(g, hero_body, R(pad + 24, geo.hero.Y + 62, card_w - 48, 20), 12, k_sub, false, true);
    if (alert_visible(m)) {
        // The alert banner: the measured state has stayed partial for more passes
        // than the settling time allows, and this names what is still wrong. It sits
        // inside the hero card so it cannot cover a control, and the layout reserves
        // its height. The predicate is the same one the layout asks, so the strip and
        // the reserved height can never disagree with the hero above them.
        RectF strip = R(pad + 16, geo.hero.Y + 84, card_w - 32, 26);
        fill_round(g, strip, 8 * g_scale, k_amber_soft, k_amber);
        label(g, alert_line(m), RectF(strip.X + S(10), strip.Y + S(4), strip.Width - S(20), S(18)), 11, k_amber,
              true, true, StringAlignmentFar);
    }

    auto button = [&](const RectF& lr, const std::wstring& text, const Color& fill, int id) {
        RectF r = R(lr.X, lr.Y, lr.Width, lr.Height);
        Color c = fill;
        if (hover == id)
            c = Color(min(255, fill.GetR() + 20), min(255, fill.GetG() + 20), min(255, fill.GetB() + 20));
        fill_round(g, r, 12 * g_scale, c, Color(0, 0, 0, 0));
        if (focus == id) focus_ring(g, r);
        label(g, text, RectF(r.X, r.Y + S(14), r.Width, S(30)), 15, Color(255, 255, 255), true, true,
              StringAlignmentCenter);
    };
    const bool confirming = confirm != ug_confirm_action::none;
    std::wstring block_text = confirm == ug_confirm_action::block ? ug_confirm_armed_label(confirm)
                                                                  : std::wstring(L"غیرفعال کردن آپدیت‌ها");
    std::wstring allow_text = confirming ? std::wstring(L"لغو") : std::wstring(L"فعال کردن آپدیت‌ها");
    button(geo.block, block_text, k_red, id_block);
    button(geo.allow, allow_text, confirming ? k_card_alt : k_green, id_allow);

    RectF list = R(geo.list.X, geo.list.Y, geo.list.Width, geo.list.Height);
    fill_round(g, list, 12 * g_scale, k_card, k_border);
    // The service names come from the one table in gated.h; only the Persian labels
    // are the window's own.
    struct row { const wchar_t* fa; const wchar_t* en; const svc_state* st; };
    row rows[k_gated_service_count] = {
        {L"سرویس به‌روزرسانی ویندوز", gated_service(0), &m.wu},
        {L"زمان‌بند به‌روزرسانی", gated_service(1), &m.uso},
        {L"سرویس محافظ به‌روزرسانی", gated_service(2), &m.medic},
    };
    for (int i = 0; i < k_gated_service_count; i++) {
        float y = geo.list.Y + 12.0f + (float)i * 30.0f;
        bool enabled = rows[i].st->ok && rows[i].st->start != SERVICE_DISABLED;
        // A launch-protected service that Windows refuses to re-enable is shown as a
        // limitation, not as a red "off" that contradicts an open gate.
        const bool exempt = !enabled && rows[i].st->ok && rows[i].st == &m.medic && m.medic_protected;
        dot(g, pad + 24, y + 8, 5,
            !rows[i].st->ok ? k_dim : enabled ? k_green : exempt ? k_amber : k_red);
        label(g, rows[i].fa, R(pad + 40, y, 260, 20), 13, k_text, false, true, StringAlignmentFar);
        const wchar_t* row_text = enabled ? L"فعال" : exempt ? L"غیرفعال (محافظت‌شده)" : L"غیرفعال";
        label(g, row_text, R(pad + card_w - 190, y, 160, 20), 12, enabled ? k_green : exempt ? k_amber : k_red,
              false, true, StringAlignmentFar);
    }
    label(g, tasks_line(m), R(pad + 24, geo.list.Y + 102, card_w - 48, 18), 11, m.tasks_fresh ? k_sub : k_amber,
          false, true);

    RectF guard_btn = R(geo.guard_btn.X, geo.guard_btn.Y, geo.guard_btn.Width, geo.guard_btn.Height);
    fill_round(g, guard_btn, 8 * g_scale, hover == id_guard ? k_card_alt : k_bg, k_border);
    if (focus == id_guard) focus_ring(g, guard_btn);
    label(g, m.guard_installed ? L"حذف سرویس نگهبان" : L"نصب سرویس نگهبان",
          RectF(guard_btn.X, guard_btn.Y + S(6), guard_btn.Width, S(18)), 11, k_sub, false, true,
          StringAlignmentCenter);
    float guard_x = geo.guard_btn.X + geo.guard_btn.Width + 16;
    dot(g, guard_x, geo.guard_btn.Y + 16, 5, m.guard_running ? k_green : k_dim);
    label(g, m.guard_running ? L"نگهبان فعال است و قفل را نگه می‌دارد"
                             : (m.guard_installed ? L"نگهبان نصب است ولی اجرا نمی‌شود" : L"نگهبان نصب نیست"),
          R(guard_x + 16, geo.guard_btn.Y + 8, card_w - (guard_x - pad) - 32, 18), 11, k_sub, false, true);

    RectF login_btn = R(geo.login.X, geo.login.Y, geo.login.Width, geo.login.Height);
    fill_round(g, login_btn, 8 * g_scale, hover == id_login ? k_card_alt : k_bg, k_border);
    if (focus == id_login) focus_ring(g, login_btn);
    dot(g, geo.login.X + 16, geo.login.Y + 16, 5, m.autostart ? k_green : k_dim);
    label(g, m.autostart ? L"اجرا در ورود: روشن" : L"اجرا در ورود: خاموش",
          RectF(login_btn.X + S(26), login_btn.Y + S(6), login_btn.Width - S(36), S(18)), 11, k_sub, false, true,
          StringAlignmentCenter);

    RectF event = R(geo.event.X, geo.event.Y, geo.event.Width, geo.event.Height);
    fill_round(g, event, 10 * g_scale, k_card, k_border);
    float event_text_w = geo.event.Width - 238;
    label(g, L"آخرین رویداد", R(geo.event.X + 14, geo.event.Y + 8, event_text_w, 16), 10, k_dim_a, false, true,
          StringAlignmentFar);
    std::wstring detail = m.last_log.empty() ? std::wstring(L"رویدادی در لاگ ثبت نشده است") : m.last_log;
    if (detail.size() > k_detail_max) detail = detail.substr(0, k_detail_max - 3) + L"...";
    label(g, detail, R(geo.event.X + 14, geo.event.Y + 24, event_text_w, 34), 10.5f, k_sub, false, false);
    // The last corrective change gets its own row: a re-disable here means something
    // put an update service or task back while the gate was blocking.
    std::wstring intervention_text = m.last_intervention.empty() ? std::wstring(L"مداخله‌ای ثبت نشده است")
                                                                 : L"آخرین مداخله: " + m.last_intervention;
    label(g, intervention_text, R(geo.event.X + 14, geo.event.Y + 64, geo.event.Width - 28, 16), 10, k_dim_a,
          false, true);

    auto ghost = [&](const RectF& lr, const wchar_t* text, int id) {
        RectF r = R(lr.X, lr.Y, lr.Width, lr.Height);
        fill_round(g, r, 9 * g_scale, hover == id ? k_card_alt : k_card, k_border);
        if (focus == id) focus_ring(g, r);
        label(g, text, RectF(r.X, r.Y + S(8), r.Width, S(18)), 11, k_sub, false, true, StringAlignmentCenter);
    };
    ghost(geo.copy, L"کپی وضعیت", id_copy);
    ghost(geo.open_log, L"بازکردن لاگ", id_log);

    RectF notes_card = R(geo.notes.X, geo.notes.Y, geo.notes.Width, geo.notes.Height);
    fill_round(g, notes_card, 10 * g_scale, k_card, k_border);
    if (confirming) {
        // A confirmation, not a dialog: the consequences and the way back take over
        // the notes card, the armed button says what its second click does, and the
        // green button becomes the cancel.
        label(g, ug_confirm_title(confirm), R(geo.notes.X + 16, geo.notes.Y + 8, geo.notes.Width - 32, 18), 11,
              k_amber, true, true, StringAlignmentFar);
        label(g, ug_confirm_body(confirm) + L"\n" + ug_confirm_undo(confirm),
              R(geo.notes.X + 16, geo.notes.Y + 28, geo.notes.Width - 32, geo.notes.Height - 36), 10.5f, k_text, false,
              true, StringAlignmentFar);
    } else if (ug_elevation::pending_busy(g_pending)) {
        // The operation is with the administrator token now: the card says which of
        // the two things is happening (the prompt, or the work) and what a cancel
        // would mean. The hero above keeps showing the measured mode, because this
        // window has not observed a transition yet.
        label(g, ug_elevation::pending_title(g_pending),
              R(geo.notes.X + 16, geo.notes.Y + 8, geo.notes.Width - 32, 18), 11, k_blue, true, true,
              StringAlignmentFar);
        const std::vector<std::wstring> lines = ug_elevation::pending_lines(g_pending);
        for (size_t i = 0; i < lines.size(); i++) {
            label(g, lines[i], R(geo.notes.X + 16, geo.notes.Y + 28.0f + (float)i * 17.0f, geo.notes.Width - 32, 16),
                  10.5f, k_dim_a, false, true, StringAlignmentFar);
        }
    } else {
        bool failed = m.has_result && !m.last_ok && !m.last_cancelled;
        // A transition the guard is still working on is not a failure: the card says
        // it is pending instead of painting it red.
        bool pending = m.has_result && m.last_pending && !m.last_ok;
        const wchar_t* notes_title = pending ? L"نتیجه‌ی آخرین عملیات: در انتظار داوری" :
                                     m.last_cancelled ? L"نتیجه‌ی آخرین عملیات: لغو شد" :
                                     failed ? L"نتیجه‌ی آخرین عملیات: ناقص" :
                                     m.has_result ? L"نتیجه‌ی آخرین عملیات: موفق" :
                                     m.mode == gate_mode::partial ? L"دلیل وضعیت ناقص" : L"گزارش وضعیت";
        Color title_color = pending   ? k_amber
                            : m.last_cancelled ? k_amber
                            : failed  ? k_red
                            : (!m.has_result && m.mode == gate_mode::partial) ? k_amber
                                                                             : k_sub;
        label(g, notes_title, R(geo.notes.X + 16, geo.notes.Y + 8, geo.notes.Width - 32, 18), 11, title_color, true,
              true, StringAlignmentFar);
        int capacity = (int)((geo.notes.Height - 28) / 17);
        if (capacity < 0) capacity = 0;
        int shown = (int)m.notes.size();
        if (shown > capacity) shown = capacity;
        for (int i = 0; i < shown; i++) {
            std::wstring line = m.notes[i];
            if (line.size() > k_note_max) line = line.substr(0, k_note_max - 3) + L"...";
            label(g, line, R(geo.notes.X + 16, geo.notes.Y + 28.0f + (float)i * 17.0f, geo.notes.Width - 32, 16),
                  10.5f, k_dim_a, false, false);
        }
        if (shown == 0) {
            label(g, L"خطا یا هشداری ثبت نشده است.", R(geo.notes.X + 16, geo.notes.Y + 28, geo.notes.Width - 32, 16),
                  10.5f, k_dim_a, false, true, StringAlignmentFar);
        }
    }
}
static int hit_test(const geometry& geo, float x, float y) {
    for (int i = 0; i < k_focus_count; i++) {
        RectF r = control_rect(geo, k_focus_ids[i]);
        if (x >= r.X && x <= r.GetRight() && y >= r.Y && y <= r.GetBottom()) return k_focus_ids[i];
    }
    return id_none;
}

} // namespace ui


static ui::model g_model;
static int g_hover = 0;
static int g_focus = 0;         // id of the keyboard focus target, 0 when none
static bool g_has_focus = false;
static std::wstring g_sig;
// Destructive clicks are armed here first; see confirm.h for the transitions.
static ug_confirmer g_confirmer;
static HWND g_tip = nullptr;
static std::wstring g_tip_text;

static void record_result(const op_result& r) {
    g_model.has_result = true;
    g_model.last_ok = r.ok;
    g_model.last_pending = r.pending;
    g_model.last_cancelled = r.cancelled;
    g_model.notes.clear();
    // The card shows four lines at most, in the order the operation recorded them:
    // the summary, then the notes the CLI prints for the same run, then the
    // documented exceptions and, for a failure, what failed. A line that is already
    // on the card is not repeated.
    auto add = [](const std::wstring& line) {
        if (line.empty() || g_model.notes.size() >= 4) return;
        for (const auto& shown : g_model.notes)
            if (shown == line) return;
        g_model.notes.push_back(line);
    };
    add(r.summary);
    for (const auto& note : r.notes) add(note);
    for (const auto& exception : r.exceptions) add(exception);
    if (!r.ok)
        for (const auto& failure : r.failures) add(failure);
}

// Screen readers get a name and a role per painted region. Nothing else uses the
// annotations; the window stays a single owner-drawn client area.
static void annotate_controls(HWND hwnd) {
    ug_acc_region regions[6] = {
        {ui::id_block, ui::control_name(ui::id_block, g_model), ROLE_SYSTEM_PUSHBUTTON},
        {ui::id_allow, ui::control_name(ui::id_allow, g_model), ROLE_SYSTEM_PUSHBUTTON},
        {ui::id_guard, ui::control_name(ui::id_guard, g_model), ROLE_SYSTEM_PUSHBUTTON},
        {ui::id_login, ui::control_name(ui::id_login, g_model), ROLE_SYSTEM_PUSHBUTTON},
        {ui::id_copy, ui::control_name(ui::id_copy, g_model), ROLE_SYSTEM_PUSHBUTTON},
        {ui::id_log, ui::control_name(ui::id_log, g_model), ROLE_SYSTEM_PUSHBUTTON},
    };
    ug_acc_annotate(hwnd, regions, 6);
}

// The last-event card is one line plus a wrapped detail row, which still cannot
// show an arbitrarily long line; the tooltip carries it untruncated.
static std::wstring event_tooltip() {
    if (g_model.last_log.empty()) return L"رویدادی در لاگ ثبت نشده است.";
    return L"آخرین رویداد: " + g_model.last_log + L"  —  لاگ: " + data_path(L"guard.log");
}

static void tip_sync(HWND hwnd, bool add) {
    if (!g_tip) return;
    RECT client = {};
    GetClientRect(hwnd, &client);
    ui::geometry geo = ui::layout_for((float)client.right / g_scale, (float)client.bottom / g_scale, g_model);
    TOOLINFOW ti = {};
    ti.cbSize = sizeof(ti);
    ti.uFlags = TTF_SUBCLASS;
    ti.hwnd = hwnd;
    ti.uId = 1;
    ti.rect.left = (LONG)(geo.event.X * g_scale);
    ti.rect.top = (LONG)(geo.event.Y * g_scale);
    ti.rect.right = (LONG)(geo.event.GetRight() * g_scale);
    ti.rect.bottom = (LONG)(geo.event.GetBottom() * g_scale);
    g_tip_text = event_tooltip();
    ti.lpszText = const_cast<wchar_t*>(g_tip_text.c_str());
    if (add) SendMessageW(g_tip, TTM_ADDTOOLW, 0, (LPARAM)&ti);
    else SendMessageW(g_tip, TTM_NEWTOOLRECTW, 0, (LPARAM)&ti);
    SendMessageW(g_tip, TTM_UPDATETIPTEXTW, 0, (LPARAM)&ti);
}

static void tip_create(HWND hwnd) {
    if (g_tip) return;
    INITCOMMONCONTROLSEX icc = {sizeof(icc), ICC_WIN95_CLASSES};
    InitCommonControlsEx(&icc);
    g_tip = CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr, WS_POPUP | TTS_NOPREFIX | TTS_ALWAYSTIP,
                             0, 0, 0, 0, hwnd, nullptr, GetModuleHandleW(nullptr), nullptr);
    if (!g_tip) return;
    SetWindowPos(g_tip, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    SendMessageW(g_tip, TTM_SETMAXTIPWIDTH, 0, (LPARAM)(int)(k_tooltip_max_w * g_scale));
    tip_sync(hwnd, true);
}

static void copy_status(HWND hwnd) {
    std::wstring text = ui::status_text(g_model);
    if (!OpenClipboard(hwnd)) return;
    EmptyClipboard();
    size_t bytes = (text.size() + 1) * sizeof(wchar_t);
    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (mem) {
        void* dst = GlobalLock(mem);
        if (dst) {
            memcpy(dst, text.c_str(), bytes);
            GlobalUnlock(mem);
            if (!SetClipboardData(CF_UNICODETEXT, mem)) GlobalFree(mem);
        } else {
            GlobalFree(mem);
        }
    }
    CloseClipboard();
}


static void open_log(HWND hwnd) {
    log_window_show(hwnd);
}

// The window repaints before it blocks on the UAC prompt, so the person sees what
// the prompt is for instead of a frozen window.
static void paint_now(HWND hwnd) {
    if (!hwnd || !IsWindow(hwnd)) return;
    InvalidateRect(hwnd, nullptr, FALSE);
    UpdateWindow(hwnd);
}

// One privileged operation. An elevated window (an administrator started it from an
// elevated shell) runs it in this process exactly as it always did; the unelevated
// window launches the same image with the runas verb and reads the notes and the
// exit code the child leaves in the data folder. Either way the result is the CLI's
// own verdict, and the mode the window shows afterwards is measured, never assumed.
static op_result run_privileged(ug_elevation::action act, bool force, HWND hwnd) {
    op_result r;
    if (!ug_elevation::requires_elevation(act)) return r;
    if (ug_elevation::current_probe()()) {
        if (act == ug_elevation::action::block || act == ug_elevation::action::allow)
            gate_op(act == ug_elevation::action::allow, force, r, k_window_wait_s);
        else
            r = act == ug_elevation::action::install_guard ? guard_install() : guard_remove();
        return r;
    }

    // The child is this image with the same switch the command line takes, plus the
    // nonce it reports through. --wait keeps the window's short budget: a transition
    // the guard is still running comes back as exit 3 and the card says pending.
    const std::wstring nonce = ug_elevation::new_nonce();
    std::wstring args = ug_elevation::switch_for(act);
    if (force && act == ug_elevation::action::block) args += L" --force";
    if (act == ug_elevation::action::block || act == ug_elevation::action::allow)
        args += L" --wait=" + std::to_wstring(k_window_wait_s);
    args += L" --report=" + nonce;

    g_pending = ug_elevation::pending_begin(act);
    paint_now(hwnd);
    ug_elevation::launch_request req;
    req.exe = g_exe_path;
    req.args = args;
    req.timeout_ms = k_elevation_timeout_ms;
    req.notify = [](void* context) {
        g_pending = ug_elevation::pending_prompted(g_pending);
        paint_now(static_cast<HWND>(context));
    };
    req.context = hwnd;
    const ug_elevation::launch_result launched = ug_elevation::current_launcher()(req);

    switch (launched.status) {
    case ug_elevation::launch_status::cancelled:
        g_pending = ug_elevation::pending_cancelled(g_pending);
        r.cancelled = true;
        r.ok = false;
        r.summary = ug_elevation::pending_title(g_pending);
        for (const auto& line : ug_elevation::pending_lines(g_pending)) r.note(line);
        break;
    case ug_elevation::launch_status::refused:
    case ug_elevation::launch_status::failed:
        g_pending = ug_elevation::pending_failed(g_pending, launched.error);
        r.ok = false;
        r.summary = ug_elevation::pending_title(g_pending);
        for (const auto& line : ug_elevation::pending_lines(g_pending)) r.note(line);
        break;
    case ug_elevation::launch_status::timed_out:
        // The child is still running and may still finish the transition; the window
        // says so instead of claiming either outcome.
        g_pending = ug_elevation::pending_failed(g_pending, launched.error);
        r.ok = false;
        r.pending = true;
        r.summary = L"عملیات هنوز در حال اجراست";
        r.note(L"پنجره تا پایان مهلت منتظر ماند و نتیجه‌ای نگرفت؛ وضعیت را از روی اندازه‌گیری نشان می‌دهم.");
        break;
    case ug_elevation::launch_status::started: {
        const ug_elevation::reported_result reported = ug_elevation::read_result(nonce);
        g_pending = ug_elevation::pending_finished(g_pending, (int)launched.exit_code, reported.notes);
        r.ok = launched.exit_code == 0;
        r.pending = launched.exit_code == UG_EXIT_NO_VERDICT;
        r.notes = reported.notes;
        if (!reported.present) {
            // The exit code is still the CLI's verdict; only the words are missing.
            r.summary = L"کد خروج: " + std::to_wstring(launched.exit_code);
            r.note(L"نسخه‌ی مدیر یادداشتی برنگرداند؛ فقط کد خروج را دارم.");
        } else if (!reported.notes.empty()) {
            r.summary = reported.notes.front();
        } else {
            r.summary = L"کد خروج: " + std::to_wstring(launched.exit_code);
        }
        if (launched.exit_code != 0) r.note(L"کد خروج: " + std::to_wstring(launched.exit_code));
        break;
    }
    }
    return r;
}


// One activation path for the mouse, Tab+Enter and Space.
static void activate(HWND hwnd, int id) {
    if (id == ui::id_copy) {
        copy_status(hwnd);
        return;
    }
    if (id == ui::id_log) {
        open_log(hwnd);
        return;
    }
    // One operation at a time: while an elevated one is in flight this window is
    // re-entered by its own message pump, and a second click would start a second
    // UAC prompt on top of the first.
    if (ug_elevation::pending_busy(g_pending)) return;
    // The red button and the guard's remove button change the whole machine, so
    // they are armed first: one click shows the consequences and the way back, the
    // second runs it. The green button is the cancel while anything is armed, and
    // any other click only cancels. The CLI keeps its single-step behaviour, and the
    // keyboard goes through this same function.
    const ug_confirm_action action = id == ui::id_block ? ug_confirm_action::block
                                      : (id == ui::id_guard && g_model.guard_installed)
                                            ? ug_confirm_action::guard_remove
                                            : ug_confirm_action::none;
    const ug_confirm_event event = g_confirmer.click(action, static_cast<long long>(GetTickCount64()));
    if (event == ug_confirm_event::armed || event == ug_confirm_event::disarmed) {
        InvalidateRect(hwnd, nullptr, FALSE);
        return;
    }
    if (id == ui::id_block || id == ui::id_allow) {
        // Shift+click on the red button is the window's --block --force: the refusal
        // note tells the operator about it when Windows is servicing.
        const bool force = id == ui::id_block && (GetKeyState(VK_SHIFT) & 0x8000) != 0;
        record_result(run_privileged(id == ui::id_allow ? ug_elevation::action::allow : ug_elevation::action::block,
                                     force, hwnd));
    } else if (id == ui::id_guard) {
        record_result(run_privileged(g_model.guard_installed ? ug_elevation::action::remove_guard
                                                             : ug_elevation::action::install_guard,
                                     false, hwnd));
    } else if (id == ui::id_login) {
        op_result r;
        std::wstring why;
        const bool want = !g_model.autostart;
        if (autostart_set(want, why)) {
            r.summary = want ? L"run at login: on" : L"run at login: off";
            r.note(r.summary);
            log_line(want ? L"run at login enabled" : L"run at login disabled");
        } else {
            std::wstring message = L"run at login: " + why;
            r.fail(message);
            r.summary = L"run at login: not changed";
        }
        record_result(r);
    } else {
        return;
    }
    ui::read_model(g_model);
    g_sig = ui::signature(g_model);
    annotate_controls(hwnd);
    tip_sync(hwnd, false);
    InvalidateRect(hwnd, nullptr, FALSE);
}


// The alert announcement. The guard opens one episode per run of partial passes and
// publishes it in status.ini; this process is the only one that can show a balloon,
// so it polls for a new episode even while it sits in the tray. One announcement per
// episode: the banner counts when the window is visible, the balloon when it is not,
// and the record in the data folder keeps a restart from repeating either.
static void alert_poll(HWND hwnd) {
    static long long announced = 0;
    const status_file status = read_status_file();
    if (!status.alert || status.alert_since <= 0) return;
    if (status.alert_since == announced) return;
    if (partial_alert_announced(status.alert_since)) {
        announced = status.alert_since;
        return;
    }
    if (IsWindowVisible(hwnd)) {
        announced = status.alert_since;
        partial_alert_mark_announced(status.alert_since);
        return;
    }
    // The balloon is the strip's statement in the notification area, so it obeys the
    // same rule: an episode the measurement has already left behind is not announced.
    // The guard keeps the episode open until its next pass sees the recovery, and a
    // balloon for a state that has recovered would be the same contradiction the
    // window used to paint. The decision is made once per episode, like the balloon
    // itself, so a stale episode costs one measurement rather than one every poll.
    ui::model probe;
    ui::read_model(probe);
    if (!ui::alert_visible(probe)) {
        announced = status.alert_since;
        partial_alert_mark_announced(status.alert_since);
        return;
    }
    std::wstring text = L"وضعیت ناقص مانده: ";
    for (size_t i = 0; i < status.alert_items.size(); i++) {
        if (i) text += L"، ";
        text += status.alert_items[i];
    }
    if (status.alert_items.empty()) text += L"دلیل نامشخص";
    if (text.size() > 240) text = text.substr(0, 237) + L"...";
    // The in-memory record is set whether or not the write succeeds, so a data folder
    // this process cannot write to costs the next session's memory, not a balloon
    // every fifteen seconds.
    announced = status.alert_since;
    if (tray_notify(status.alert_since, L"UpdateGate", text.c_str())) partial_alert_mark_announced(status.alert_since);
}

static void hide_to_tray(HWND hwnd) {
    tray_add(hwnd);
    // The viewer is owned by this window; leaving it on screen for an app that is
    // now hidden in the tray would be the only visible thing left of it.
    log_window_close();
    ShowWindow(hwnd, SW_HIDE);
    KillTimer(hwnd, 1);
}

static void restore_from_tray(HWND hwnd) {
    tray_remove();
    ShowWindow(hwnd, SW_SHOW);
    SetForegroundWindow(hwnd);
    SetFocus(hwnd);
    ui::read_model(g_model);
    g_sig = ui::signature(g_model);
    annotate_controls(hwnd);
    tip_sync(hwnd, false);
    SetTimer(hwnd, 1, k_ui_refresh_ms, nullptr);
    InvalidateRect(hwnd, nullptr, FALSE);
}

static int hit_test_at(HWND hwnd, LPARAM lp) {
    RECT client = {};
    GetClientRect(hwnd, &client);
    float x = (float)GET_X_LPARAM(lp) / g_scale;
    float y = (float)GET_Y_LPARAM(lp) / g_scale;
    return ui::hit_test(ui::layout_for((float)client.right / g_scale, (float)client.bottom / g_scale, g_model), x, y);
}

static LRESULT WINAPI ui_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE:
        SetTimer(hwnd, 1, k_ui_refresh_ms, nullptr);
        SetTimer(hwnd, 3, k_alert_poll_ms, nullptr);
        ui::read_model(g_model);
        g_sig = ui::signature(g_model);
        annotate_controls(hwnd);
        tip_create(hwnd);
        return 0;
    case WM_TIMER: {
        if (wp == 2) {
            const tray_retry state = tray_retry_tick();
            if (state == tray_retry::exhausted) log_line(L"tray icon could not be added");
            if (state != tray_retry::waiting) KillTimer(hwnd, 2);
            return 0;
        }
        if (wp == 3) {
            alert_poll(hwnd);
            return 0;
        }
        // The confirmation expires on its own even if the state never changes.
        const bool expired = g_confirmer.expired(static_cast<long long>(GetTickCount64()));
        ui::read_model(g_model);
        std::wstring sig = ui::signature(g_model);
        if (sig != g_sig || expired) {
            g_sig = sig;
            annotate_controls(hwnd);
            tip_sync(hwnd, false);
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }
    case WM_ERASEBKGND:
        return 1;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(hwnd, &ps);
        RECT client = {};
        GetClientRect(hwnd, &client);
        Graphics g(dc);
        ui::draw(g, (float)client.right / g_scale, (float)client.bottom / g_scale, g_model, g_hover,
                 g_has_focus ? g_focus : 0, g_confirmer.armed);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_SIZE:
        tip_sync(hwnd, false);
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    // The window handles its own Tab/arrow/Enter navigation, so the dialog
    // manager (if this window is ever placed in one) must not consume them.
    case WM_GETDLGCODE:
        return DLGC_WANTALLKEYS | DLGC_WANTARROWS | DLGC_WANTTAB;
    case WM_SETFOCUS:
        if (g_focus == ui::id_none) g_focus = ui::focus_first();
        g_has_focus = true;
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    case WM_KILLFOCUS:
        g_has_focus = false;
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    case WM_KEYDOWN: {
        ui::key_result key = ui::key_handle(g_focus, (UINT)wp, (GetKeyState(VK_SHIFT) & 0x8000) != 0,
                                           (lp & 0x40000000) != 0);
        if (key.event == ui::event_activate) activate(hwnd, g_focus);
        else if (key.event == ui::event_hide) hide_to_tray(hwnd);
        if (key.focus != g_focus) {
            g_focus = key.focus;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }
    case WM_MOUSEMOVE: {
        int id = hit_test_at(hwnd, lp);
        if (id != g_hover) {
            g_hover = id;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }
    case WM_LBUTTONUP: {
        int id = hit_test_at(hwnd, lp);
        if (id == ui::id_none) return 0;
        g_focus = id;
        activate(hwnd, id);
        return 0;
    }
    case WM_TRAY_MSG:
        ug_tray_dispatch(lp, [hwnd] { restore_from_tray(hwnd); },
                         [hwnd] {
                             tray_menu(hwnd, [hwnd] { restore_from_tray(hwnd); },
                                       [hwnd] { DestroyWindow(hwnd); });
                         });
        return 0;
    case WM_SHOW_APP:
        restore_from_tray(hwnd);
        return 0;
    case WM_DPICHANGED: {
        g_scale = (float)LOWORD(wp) / 96.0f;
        const RECT* suggested = reinterpret_cast<const RECT*>(lp);
        SetWindowPos(hwnd, nullptr, suggested->left, suggested->top, suggested->right - suggested->left,
                     suggested->bottom - suggested->top, SWP_NOZORDER | SWP_NOACTIVATE);
        SendMessageW(g_tip, TTM_SETMAXTIPWIDTH, 0, (LPARAM)(int)(k_tooltip_max_w * g_scale));
        tip_sync(hwnd, false);
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    }
    case WM_CLOSE:
        hide_to_tray(hwnd);
        return 0;
    case WM_DESTROY:
        if (g_tip) {
            DestroyWindow(g_tip);
            g_tip = nullptr;
        }
        ug_acc_shutdown();
        tray_remove();
        PostQuitMessage(0);
        return 0;
    case WM_GETMINMAXINFO: {
        auto* mmi = reinterpret_cast<MINMAXINFO*>(lp);
        // The window may now resize; only the minimum is imposed, and it is the
        // size at which layout() still keeps every card inside the client area.
        mmi->ptMinTrackSize.x = (LONG)(ui::k_min_w * g_scale);
        mmi->ptMinTrackSize.y = (LONG)(ui::k_min_h * g_scale);
        return 0;
    }
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

int run_gui(bool start_in_tray) {
    // One window per session. The handle is held for as long as the window lives and
    // closed on the way out, so a second instance sees the mutex only while the first
    // one is really running.
    ug::unique_handle instance(CreateMutexW(nullptr, FALSE, L"Local\\UpdateGateUI"));
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        HWND existing = FindWindowW(L"UpdateGateWindow", nullptr);
        if (existing) PostMessageW(existing, WM_SHOW_APP, 0, 0);
        return 0;
    }
    GdiplusStartupInput gdi_input;
    if (GdiplusStartup(&g_gdi_token, &gdi_input, nullptr) != Status::Ok) return 1;
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = ui_proc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = nullptr;
    wc.hIcon = LoadIconW(wc.hInstance, MAKEINTRESOURCEW(100));
    wc.hIconSm = wc.hIcon;
    wc.lpszClassName = L"UpdateGateWindow";
    RegisterClassExW(&wc);

    // Compute the whole frame for the system DPI before the window exists. The old
    // code sized it with the DPI-unaware AdjustWindowRectEx and then resized it with
    // GetDpiForWindow + SetWindowPos after creation, which showed as a first-paint
    // jump on non-100% displays.
    const DWORD style = WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_THICKFRAME | WS_POPUP;
    const UINT dpi = GetDpiForSystem();
    g_scale = dpi / 96.0f;
    RECT rc = {0, 0, (LONG)(k_window_w * g_scale), (LONG)(k_window_h * g_scale)};
    AdjustWindowRectExForDpi(&rc, style, FALSE, 0, dpi);
    HWND hwnd = CreateWindowExW(0, L"UpdateGateWindow", L"UpdateGate", style,
                                CW_USEDEFAULT, CW_USEDEFAULT, rc.right - rc.left, rc.bottom - rc.top,
                                nullptr, nullptr, wc.hInstance, nullptr);
    if (!hwnd) return 1;

    // CW_USEDEFAULT places the window on the primary monitor, which is the monitor
    // GetDpiForSystem describes; a different window DPI is therefore a real
    // difference (a policy or a monitor change), fixed before the first paint.
    const UINT window_dpi = GetDpiForWindow(hwnd);
    if (window_dpi != 0 && window_dpi != dpi) {
        g_scale = window_dpi / 96.0f;
        RECT fixed = {0, 0, (LONG)(k_window_w * g_scale), (LONG)(k_window_h * g_scale)};
        AdjustWindowRectExForDpi(&fixed, style, FALSE, 0, window_dpi);
        SetWindowPos(hwnd, nullptr, 0, 0, fixed.right - fixed.left, fixed.bottom - fixed.top,
                     SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
    }

    ug_ui::apply_dark_frame(hwnd);

    if (start_in_tray) {
        tray_add(hwnd);
        ShowWindow(hwnd, SW_HIDE);
        KillTimer(hwnd, 1);
    } else {
        ShowWindow(hwnd, SW_SHOWDEFAULT);
        UpdateWindow(hwnd);
        SetFocus(hwnd);
    }

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    ug_acc_shutdown();
    CoUninitialize();
    GdiplusShutdown(g_gdi_token);
    return 0;
}
