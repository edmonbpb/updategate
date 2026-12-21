// Scratch harness (not part of the repository): drives the app's keyboard focus
// state machine and asserts the resized layout stays inside the client area at
// the minimum size, then renders the real draw() to PNG off-screen.
#include <cstdio>
#include <vector>
#include <string>
#include <windows.h>
#include <gdiplus.h>
#include "ug_app_unit.h"

using namespace Gdiplus;

static int failures = 0;
static int checks = 0;

static void check(bool ok, const char* what) {
    checks++;
    std::printf("%s %s\n", ok ? "ok  " : "FAIL", what);
    if (!ok) failures++;
}

static bool inside(const RectF& r, float w, float h) {
    return r.X >= 0 && r.Y >= 0 && r.GetRight() <= w && r.GetBottom() <= h && r.Width > 0 && r.Height > 0;
}

static bool overlaps(const RectF& a, const RectF& b) {
    return !(a.GetRight() <= b.X || b.GetRight() <= a.X || a.GetBottom() <= b.Y || b.GetBottom() <= a.Y);
}

static bool save_png(Bitmap& bmp, const wchar_t* path) {
    CLSID clsid = {};
    UINT count = 0, bytes = 0;
    GetImageEncodersSize(&count, &bytes);
    if (!bytes) return false;
    std::vector<BYTE> buf(bytes);
    ImageCodecInfo* codecs = reinterpret_cast<ImageCodecInfo*>(buf.data());
    GetImageEncoders(count, bytes, codecs);
    for (UINT i = 0; i < count; i++)
        if (wcscmp(codecs[i].MimeType, L"image/png") == 0) {
            clsid = codecs[i].Clsid;
            return bmp.Save(path, &clsid, nullptr) == Status::Ok;
        }
    return false;
}

static ui::model sample_model() {
    ui::model m;
    m.mode = gate_mode::blocked;
    m.intent = gate_mode::blocked;
    m.wu.start = SERVICE_DISABLED;
    m.wu.state = SERVICE_STOPPED;
    m.wu.ok = true;
    m.uso.start = SERVICE_DISABLED;
    m.uso.state = SERVICE_STOPPED;
    m.uso.ok = true;
    m.medic.start = SERVICE_DISABLED;
    m.medic.state = SERVICE_STOPPED;
    m.medic.ok = true;
    m.medic_protected = true;
    m.tasks_disabled = 23;
    m.tasks_total = 23;
    m.tasks_measured_at = ug_now_seconds() - 120;
    m.tasks_stale = false;
    m.tasks_fresh = true;
    m.guard_installed = true;
    m.guard_running = true;
    m.has_result = true;
    m.last_ok = true;
    m.clock = L"19:55";
    m.autostart = true;
    m.last_log = L"2026-12-19 18:20:15  gate: blocked (23/23 tasks, 3 services) ";
    m.notes.push_back(L"قفل اعمال شد: ۲۳ از ۲۳ تسک و ۳ سرویس آپدیت غیرفعال شدند.");
    m.notes.push_back(L"exception: service WaaSMedicSvc is launch-protected (level 2)");
    return m;
}

static void layout_at(float w, float h, float scale) {
    g_scale = scale;
    ui::geometry geo = ui::layout(w, h);
    std::printf("-- layout %.0fx%.0f @ %.2fx\n", w, h, scale);
    RectF cards[] = {geo.hero, geo.list, geo.event, geo.notes};
    for (const RectF& r : cards) check(inside(r, w, h), "card inside the client area");
    RectF controls[] = {geo.block, geo.allow, geo.guard_btn, geo.login, geo.copy, geo.open_log};
    int ids[] = {ui::id_block, ui::id_allow, ui::id_guard, ui::id_login, ui::id_copy, ui::id_log};
    for (int i = 0; i < 6; i++) {
        RectF r = controls[i];
        check(inside(r, w, h), "control inside the client area");
        check(r.Height >= 30, "control is tall enough for a focus ring and a label");
        check(ui::hit_test(geo, r.X + r.Width / 2, r.Y + r.Height / 2) == ids[i], "hit test finds its control");
        RectF from_geo = ui::control_rect(geo, ids[i]);
        check(from_geo.X == r.X && from_geo.Y == r.Y && from_geo.Width == r.Width && from_geo.Height == r.Height,
              "control_rect matches layout");
    }
    check(!overlaps(geo.block, geo.allow), "the two gate buttons do not overlap");
    check(!overlaps(geo.copy, geo.open_log), "copy and open-log do not overlap");
    check(geo.copy.X >= geo.event.X && geo.copy.GetRight() <= geo.event.GetRight() &&
              geo.copy.Y >= geo.event.Y && geo.copy.GetBottom() <= geo.event.GetBottom(),
          "copy lives inside the last-event card");
    check(geo.open_log.X >= geo.event.X && geo.open_log.GetRight() <= geo.event.GetRight() &&
              geo.open_log.Y >= geo.event.Y && geo.open_log.GetBottom() <= geo.event.GetBottom(),
          "open-log lives inside the last-event card");
    check(geo.list.GetBottom() < geo.guard_btn.Y, "the service list clears the guard row");
    check(geo.guard_btn.GetBottom() < geo.event.Y, "the guard row clears the last-event card");
    check(geo.event.GetBottom() < geo.notes.Y, "the last-event card clears the notes card");
    check(geo.notes.Height >= 96, "the notes card keeps its minimum height");
    check(geo.notes.GetBottom() <= h, "the notes card ends inside the client area");
    float capacity = (geo.notes.Height - 28) / 17;
    check(capacity >= 4 || h < 636, "the notes card fits the title and four reason rows");
    check(geo.notes.GetBottom() == h - 18, "the notes card takes all remaining height");
}

static void focus_machine() {
    std::printf("-- focus/activation state machine\n");
    ui::key_result k = ui::key_handle(0, VK_TAB, false, false);
    check(k.focus == ui::id_block && k.event == ui::event_none, "first Tab from nothing focuses the block button");
    k = ui::key_handle(0, VK_TAB, true, false);
    check(k.focus == ui::id_log, "first Shift+Tab from nothing focuses the last control");
    k = ui::key_handle(ui::id_log, VK_TAB, false, false);
    check(k.focus == ui::id_block, "Tab wraps from the last control to the first");
    k = ui::key_handle(ui::id_block, VK_TAB, true, false);
    check(k.focus == ui::id_log, "Shift+Tab wraps from the first control to the last");
    k = ui::key_handle(ui::id_allow, VK_LEFT, false, false);
    check(k.focus == ui::id_block, "left arrow moves focus backwards");
    k = ui::key_handle(ui::id_allow, VK_RIGHT, false, false);
    check(k.focus == ui::id_guard, "right arrow moves focus forwards");
    k = ui::key_handle(ui::id_guard, VK_DOWN, false, false);
    check(k.focus == ui::id_login, "down arrow moves focus forwards to the run-at-login toggle");
    k = ui::key_handle(ui::id_login, VK_DOWN, false, false);
    check(k.focus == ui::id_copy, "down arrow walks on to the copy button");
    k = ui::key_handle(ui::id_guard, VK_HOME, false, false);
    check(k.focus == ui::id_block, "Home focuses the first control");
    k = ui::key_handle(ui::id_guard, VK_END, false, false);
    check(k.focus == ui::id_log, "End focuses the last control");
    k = ui::key_handle(ui::id_block, VK_RETURN, false, false);
    check(k.event == ui::event_activate && k.focus == ui::id_block, "Enter activates the focused control");
    k = ui::key_handle(ui::id_guard, VK_SPACE, false, false);
    check(k.event == ui::event_activate, "Space activates the focused control");
    k = ui::key_handle(ui::id_block, VK_RETURN, false, true);
    check(k.event == ui::event_none, "an auto-repeated Enter does not activate twice");
    k = ui::key_handle(ui::id_none, VK_RETURN, false, false);
    check(k.event == ui::event_none, "Enter with no focus target does nothing");
    k = ui::key_handle(ui::id_copy, VK_ESCAPE, false, false);
    check(k.event == ui::event_hide, "Escape hides the window");
    int seen[6] = {};
    int at = 0;
    for (int i = 0; i < 6; i++) {
        at = ui::key_handle(at, VK_TAB, false, false).focus;
        for (int j = 0; j < 6; j++)
            if (ui::k_focus_ids[j] == at) seen[j]++;
    }
    for (int i = 0; i < 6; i++) check(seen[i] == 1, "every control is reachable exactly once per Tab cycle");
    for (int j = 0; j < 6; j++)
        check(ui::control_name(ui::k_focus_ids[j], sample_model())[0] != 0, "every control has an accessible name");
    check(ui::hit_test(ui::layout(600, 636), 0, 0) == ui::id_none, "a click outside every control hits nothing");
}

static void status_text_check() {
    ui::model m = sample_model();
    std::wstring text = ui::status_text(m);
    check(text.find(L"حالت:") != std::wstring::npos, "status text carries the mode");
    check(text.find(L"wuauserv:") != std::wstring::npos, "status text carries the services");
    check(text.find(L"تسک‌ها:") != std::wstring::npos, "status text carries the task counters");
    check(text.find(L"آخرین رویداد:") != std::wstring::npos, "status text carries the last event");
    check(text.find(L"لاگ:") != std::wstring::npos, "status text carries the log path");
    check(ui::tasks_line(m).find(L"23") != std::wstring::npos, "task line counts the disabled tasks");
}

static void render(float w, float h, float scale, int focus, int hover, const wchar_t* path) {
    g_scale = scale;
    int pw = (int)(w * scale);
    int ph = (int)(h * scale);
    Bitmap bmp(pw, ph, PixelFormat32bppARGB);
    Graphics g(&bmp);
    ui::draw(g, w, h, sample_model(), hover, focus, ug_confirm_action::none);
    bool ok = save_png(bmp, path);
    std::printf("%s %S %dx%d focus=%d hover=%d\n", ok ? "ok  " : "FAIL", path, pw, ph, focus, hover);
    checks++;
    if (!ok) failures++;
}

int main() {
    GdiplusStartupInput input;
    ULONG_PTR token = 0;
    GdiplusStartup(&token, &input, nullptr);

    for (float scale : {1.0f, 1.25f, 1.5f, 2.0f}) {
        layout_at(ui::k_min_w, ui::k_min_h, scale);
        layout_at(720, 660, scale);
        layout_at(1180, 820, scale);
        layout_at(1920, 1080, scale);
    }
    // The minimum height is derived from the content, not guessed.
    ui::geometry at_min = ui::layout(ui::k_min_w, ui::k_min_h);
    check(at_min.notes.GetBottom() == ui::k_min_h - 18, "the minimum height is the last card plus the margin");
    for (float h : {ui::k_min_h, 700.0f, 1080.0f})
        check(ui::layout(ui::k_min_w, h).notes.Height >= 96, "the notes card never falls under its minimum");

    focus_machine();
    status_text_check();

    render(720, 660, 1.25f, ui::id_block, 0, L"app-design.png");
    render(ui::k_min_w, ui::k_min_h, 1.0f, ui::id_log, ui::id_guard, L"app-min.png");
    render(1180, 820, 1.0f, ui::id_copy, 0, L"app-large.png");

    std::printf("app ui harness: %d checks, %d failed\n", checks, failures);
    GdiplusShutdown(token);
    return failures ? 1 : 0;
}
