// Scratch harness (not part of the repository): drives the installer wizard's
// keyboard focus/page state machine and asserts the resized layout stays inside
// the client area at the minimum size, then renders the real paint to PNG.
#include <cstdio>
#include <vector>
#include <windows.h>
#include <gdiplus.h>
#include "ug_setup_unit.h"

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

static void expect_order(int page, bool installed_now, const std::vector<int>& want) {
    std::vector<int> got = focus_ids(page, installed_now);
    check(got == want, "focus order matches the page");
}

static void layout_at(float w, float h, float scale) {
    g_scale = scale;
    geometry geo = layout(w, h);
    std::printf("-- layout %.0fx%.0f @ %.2fx\n", w, h, scale);
    check(inside(geo.card, w, h), "the card is inside the client area");
    RectF controls[] = {geo.next, geo.cancel, geo.browse, geo.chk[0], geo.chk[1], geo.chk[2], geo.chk[3]};
    for (const RectF& r : controls) {
        check(inside(r, w, h), "a control is inside the client area");
        check(r.Width >= 22 && r.Height >= 22, "a control is big enough to focus");
    }
    check(geo.card.GetBottom() <= geo.next.Y, "the card clears the action row");
    check(geo.browse.GetRight() <= geo.card.GetRight() && geo.browse.Y >= geo.card.Y &&
              geo.browse.GetBottom() <= geo.card.GetBottom(),
          "the browse button lives inside the card");
    for (int i = 0; i < 4; i++) {
        RectF row = row_rect(geo, i);
        check(row.GetRight() <= geo.card.GetRight() && row.Y >= geo.card.Y && row.GetBottom() <= geo.card.GetBottom(),
              "a check row lives inside the card");
    }
    check(geo.next.GetBottom() <= h, "the primary action stays inside the window");
    check(geo.next.GetRight() < geo.cancel.X, "the action buttons do not overlap");
    check(geo.next.Y == h - 70, "the action row is anchored to the bottom");
}

static void state_machine() {
    std::printf("-- focus/page state machine\n");
    expect_order(PAGE_WELCOME, false, {ID_NEXT, ID_CANCEL});
    expect_order(PAGE_WELCOME, true, {ID_REMOVE, ID_CANCEL});
    expect_order(PAGE_PATH, true, {ID_BROWSE, ID_NEXT, ID_CANCEL});
    expect_order(PAGE_OPTIONS, true, {ID_CHK_SHORTCUT, ID_CHK_SERVICE, ID_CHK_RUN, ID_CHK_LOGIN, ID_NEXT, ID_CANCEL});
    expect_order(PAGE_BUSY, true, {});
    expect_order(PAGE_DONE, true, {ID_FINISH});

    std::vector<int> path = focus_ids(PAGE_PATH, false);
    check(focus_move(path, 0, 1) == ID_BROWSE, "first Tab focuses the first control on the page");
    check(focus_move(path, 0, -1) == ID_CANCEL, "first Shift+Tab focuses the last control");
    check(focus_move(path, ID_CANCEL, 1) == ID_BROWSE, "Tab wraps forward");
    check(focus_move(path, ID_BROWSE, -1) == ID_CANCEL, "Shift+Tab wraps backward");
    check(focus_move({}, ID_NEXT, 1) == ID_NONE, "a busy page has no focus target");

    check(intent_of(ID_NEXT) == intent_advance, "next advances");
    check(intent_of(ID_CANCEL) == intent_cancel, "cancel cancels");
    check(intent_of(ID_BROWSE) == intent_browse, "browse browses");
    check(intent_of(ID_REMOVE) == intent_remove, "remove removes");
    check(intent_of(ID_FINISH) == intent_finish, "finish finishes");
    check(intent_of(ID_CHK_SERVICE) == intent_toggle, "a check row toggles");
    check(intent_of(ID_NONE) == intent_none, "nothing does nothing");

    check(page_after(PAGE_WELCOME, intent_advance) == PAGE_PATH, "advance: welcome to path");
    check(page_after(PAGE_PATH, intent_advance) == PAGE_OPTIONS, "advance: path to options");
    check(page_after(PAGE_OPTIONS, intent_advance) == PAGE_OPTIONS, "advance on options is the install itself");
    check(page_after(PAGE_DONE, intent_advance) == PAGE_DONE, "advance past the last page stays");
    check(page_after(PAGE_PATH, intent_cancel) == PAGE_PATH, "cancel does not move the page");

    std::vector<int> options = focus_ids(PAGE_OPTIONS, true);
    key_result k = key_handle(options, ID_NONE, VK_TAB, false, false, PAGE_OPTIONS);
    check(k.focus == ID_CHK_SHORTCUT && k.event == event_none, "Tab focuses the first control");
    k = key_handle(options, ID_NONE, VK_TAB, true, false, PAGE_OPTIONS);
    check(k.focus == ID_CANCEL, "Shift+Tab focuses the last control");
    k = key_handle(options, ID_NEXT, VK_RETURN, false, false, PAGE_OPTIONS);
    check(k.event == event_activate && k.focus == ID_NEXT, "Enter activates the focused control");
    k = key_handle(options, ID_CHK_RUN, VK_SPACE, false, false, PAGE_OPTIONS);
    check(k.event == event_activate, "Space activates a check row");
    k = key_handle(options, ID_NEXT, VK_RETURN, false, true, PAGE_OPTIONS);
    check(k.event == event_none, "auto-repeat does not activate twice");
    k = key_handle(options, ID_NEXT, VK_RETURN, false, false, PAGE_BUSY);
    check(k.event == event_none, "the busy page ignores activation");
    k = key_handle(options, ID_CHK_SERVICE, VK_ESCAPE, false, false, PAGE_OPTIONS);
    check(k.event == event_dismiss, "Escape dismisses the wizard");
    k = key_handle(options, ID_CHK_SERVICE, VK_ESCAPE, false, false, PAGE_BUSY);
    check(k.event == event_none, "Escape is ignored while installing");
    k = key_handle(options, ID_NONE, VK_HOME, false, false, PAGE_OPTIONS);
    check(k.focus == ID_CHK_SHORTCUT, "Home focuses the first control");
}

static void hit_checks() {
    std::printf("-- hit testing\n");
    g_scale = 1.0f;
    float w = 640, h = 448;
    geometry geo = layout(w, h);
    g_page = PAGE_OPTIONS;
    check(hit_test(w, h, geo.next.X + 5, geo.next.Y + 5) == ID_NEXT, "options: primary button");
    check(hit_test(w, h, geo.cancel.X + 5, geo.cancel.Y + 5) == ID_CANCEL, "options: cancel button");
    for (int i = 0; i < 4; i++)
        check(hit_test(w, h, geo.chk[i].X + 11, geo.chk[i].Y + 11) == ID_CHK_SHORTCUT + i,
              "options: check row");
    g_page = PAGE_PATH;
    check(hit_test(w, h, geo.browse.X + 5, geo.browse.Y + 5) == ID_BROWSE, "path: browse button");
    check(hit_test(w, h, geo.next.X + 5, geo.next.Y + 5) == ID_NEXT, "path: primary button");
    g_page = PAGE_DONE;
    check(hit_test(w, h, geo.next.X + 5, geo.next.Y + 5) == ID_FINISH, "done: finish button");
    g_page = PAGE_WELCOME;
    int welcome = hit_test(w, h, geo.next.X + 5, geo.next.Y + 5);
    check(welcome == ID_NEXT || welcome == ID_REMOVE, "welcome: primary button follows installation state");
    check(hit_test(w, h, w - 2, h - 2) == ID_NONE, "the corner hits nothing");
    g_page = PAGE_BUSY;
    check(hit_test(w, h, geo.next.X + 5, geo.next.Y + 5) == ID_NONE, "the busy page takes no clicks");
}

static void render(float w, float h, int page, int focus, const wchar_t* path) {
    g_page = page;
    g_scale = 1.0f;
    g_focus = focus;
    g_has_focus = true;
    g_ok = true;
    g_note.clear();
    Bitmap bmp((int)w, (int)h, PixelFormat32bppARGB);
    Graphics g(&bmp);
    HDC dc = g.GetHDC();
    paint_dc(dc, w, h);
    g.ReleaseHDC(dc);
    bool ok = save_png(bmp, path);
    std::printf("%s %ls %dx%d page=%d focus=%d\n", ok ? "ok  " : "FAIL", path, (int)w, (int)h, page, focus);
    checks++;
    if (!ok) failures++;
}

int main() {
    GdiplusStartupInput input;
    ULONG_PTR token = 0;
    GdiplusStartup(&token, &input, nullptr);

    for (float scale : {1.0f, 1.25f, 1.5f, 2.0f}) {
        layout_at(k_min_w, k_min_h, scale);
        layout_at(640, 448, scale);
        layout_at(900, 700, scale);
    }
    state_machine();
    hit_checks();

    render(640, 448, PAGE_OPTIONS, ID_CHK_SERVICE, L"setup-design.png");
    render(k_min_w, k_min_h, PAGE_OPTIONS, ID_NEXT, L"setup-min.png");
    render(640, 448, PAGE_PATH, ID_BROWSE, L"setup-path.png");

    std::printf("setup ui harness: %d checks, %d failed\n", checks, failures);
    GdiplusShutdown(token);
    return failures ? 1 : 0;
}
