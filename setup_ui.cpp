// language: C++, file: setup_ui.cpp, target: Windows 10/11 x64, MSVC
// The installer wizard: pages, layout, painting, hit testing, keyboard focus,
// accessibility annotations, the worker thread that runs the install, and the
// process entry point. The work itself is installer.cpp.
#include "setup_ui.h"

#include "confirm.h"
#include "installer.h"
#include "setup_flow.h"
#include "uiaccess.h"

#include <atomic>
#include <cstdio>
#include <dwmapi.h>
#include <functional>
#include <gdiplus.h>
#include <objbase.h>
#include <shellapi.h>
#include <shlobj.h>
#include <string>
#include <vector>
#include <windows.h>
#include <windowsx.h>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "uuid.lib")
#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "dwmapi.lib")

using namespace Gdiplus;

// ---------------------------------------------------------------- UI

static HWND g_hwnd = nullptr;
static std::wstring g_step;
static std::wstring g_note;
static int g_page = 0;
static int g_percent = 0;
static int g_hover = -1;
static int g_focus = 0;         // id of the keyboard focus target
static bool g_has_focus = false;
static std::vector<int> g_focus_order;
static bool g_ok = true;
static bool g_removing = false;
static bool opt_shortcut = true;
static bool opt_service = true;
static bool opt_run = true;
static bool opt_login = true;
static float g_scale = 1.0f;

enum class outcome { ok, failed, cancelled };

// The install or removal runs on a worker thread and talks to the window through
// these two messages, so nothing below is touched from the worker after it posts.
#define WM_SETUP_PROGRESS (WM_APP + 1)
#define WM_SETUP_DONE (WM_APP + 2)

struct setup_job {
    bool removing = false;
    bool want_service = true;
    bool want_shortcut = true;
    bool want_login = true;
    bool ok = false;
    bool cancelled = false;
    std::wstring log;
    ug_restore_verdict verdict;
};

static setup_job g_job;
static outcome g_outcome = outcome::ok;
static ug_restore_verdict g_verdict;
static ug_confirmer g_confirmer;
static std::atomic<bool> g_cancel_requested{false};
static bool g_busy = false;
static HANDLE g_thread = nullptr;
static ug_install_step g_install_phase = ug_install_step::path;

static const Color k_bg(0x0B, 0x0D, 0x10);
static const Color k_card(0x12, 0x16, 0x1C);
static const Color k_card_alt(0x17, 0x1C, 0x24);
static const Color k_border(0x24, 0x2A, 0x34);
static const Color k_text(0xE7, 0xEB, 0xF1);
static const Color k_sub(0x8C, 0x95, 0xA4);
static const Color k_green(0x2B, 0xD5, 0x76);
static const Color k_red(0xE5, 0x48, 0x4D);
static const Color k_amber(0xF2, 0xA6, 0x3B);
static const Color k_dim(0x6C, 0x76, 0x86);

enum { PAGE_WELCOME, PAGE_PATH, PAGE_OPTIONS, PAGE_BUSY, PAGE_DONE };
enum {
    ID_NONE, ID_NEXT, ID_CANCEL, ID_BROWSE, ID_REMOVE, ID_FINISH,
    ID_CHK_SHORTCUT, ID_CHK_SERVICE, ID_CHK_RUN, ID_CHK_LOGIN
};

static float S(float v) { return v * g_scale; }
static RectF R(float x, float y, float w, float h) { return RectF(S(x), S(y), S(w), S(h)); }

static void round_rect(GraphicsPath& p, const RectF& r, float radius) {
    float d = radius * 2;
    p.AddArc(r.X, r.Y, d, d, 180.0f, 90.0f);
    p.AddArc(r.GetRight() - d, r.Y, d, d, 270.0f, 90.0f);
    p.AddArc(r.GetRight() - d, r.GetBottom() - d, d, d, 0.0f, 90.0f);
    p.AddArc(r.X, r.GetBottom() - d, d, d, 90.0f, 90.0f);
    p.CloseFigure();
}

static void fill_round(Graphics& g, const RectF& r, float radius, const Color& fill, const Color& border) {
    GraphicsPath p;
    round_rect(p, r, radius);
    SolidBrush b(fill);
    g.FillPath(&b, &p);
    if (border.GetA() > 0) {
        Pen pen(border, 1.0f);
        g.DrawPath(&pen, &p);
    }
}

static void label(Graphics& g, const std::wstring& text, const RectF& r, float size, const Color& color,
                  bool bold = false, bool rtl = false, StringAlignment align = StringAlignmentNear) {
    FontFamily family(L"Segoe UI");
    Font font(&family, size * g_scale, bold ? FontStyleBold : FontStyleRegular, UnitPixel);
    StringFormat fmt;
    fmt.SetAlignment(align);
    if (rtl) fmt.SetFormatFlags(StringFormatFlagsDirectionRightToLeft);
    SolidBrush brush(color);
    g.DrawString(text.c_str(), (INT)text.size(), &font, r, &fmt, &brush);
}

static const float k_min_w = 560;   // logical px: the Persian description still wraps inside its card
static const float k_min_h = 448;   // logical px: header, card and the action row

static float pad_for(float w) { return w < 600 ? 20.0f : 24.0f; }

struct geometry {
    RectF card, next, cancel, browse, chk[4];
};

// Logical (96-DPI) pixels. The card stretches with the window, the action row
// stays at the bottom and every other control keeps its distance to the card's
// right edge, so the wizard fills a bigger window instead of leaving it blank.
static geometry layout(float w, float h) {
    float pad = pad_for(w);
    geometry geo;
    float card_h = h - 78 - 96;
    if (card_h < 272) card_h = 272;
    geo.card = RectF(pad, 78, w - pad * 2, card_h);
    geo.next = RectF(pad, h - 70, 150, 44);
    geo.cancel = RectF(pad + 150 + 12, h - 70, 150, 44);
    geo.browse = RectF(pad + geo.card.Width - 160, 196 + 9, 150, 36);
    for (int i = 0; i < 4; i++)
        geo.chk[i] = RectF(pad + geo.card.Width - 44, 172.0f + (float)i * 46.0f, 22, 22);
    return geo;
}

static float inner_x(const geometry& geo) { return geo.card.X + 22; }
static float inner_w(const geometry& geo) { return geo.card.Width - 44; }

static RectF row_rect(const geometry& geo, int i) {
    return RectF(inner_x(geo), geo.chk[i].Y - 6, inner_w(geo), 34);
}

enum ui_intent {
    intent_none,
    intent_advance,
    intent_cancel,
    intent_browse,
    intent_remove,
    intent_finish,
    intent_toggle,
};

// The primary action is page-dependent: remove on an installed welcome page,
// install on the options page, finish on the last page.
static int primary_id(int page, bool installed_now) {
    if (page == PAGE_WELCOME) return installed_now ? ID_REMOVE : ID_NEXT;
    if (page == PAGE_DONE) return ID_FINISH;
    return ID_NEXT;
}

// Tab/arrow order in reading order: controls inside the card first, then the
// action row. A busy page has no target, so keys are ignored until it ends.
static std::vector<int> focus_ids(int page, bool installed_now) {
    std::vector<int> ids;
    if (page == PAGE_BUSY) return ids;
    if (page == PAGE_PATH) ids.push_back(ID_BROWSE);
    if (page == PAGE_OPTIONS) {
        ids.push_back(ID_CHK_SHORTCUT);
        ids.push_back(ID_CHK_SERVICE);
        ids.push_back(ID_CHK_RUN);
        ids.push_back(ID_CHK_LOGIN);
    }
    ids.push_back(primary_id(page, installed_now));
    if (page != PAGE_DONE) ids.push_back(ID_CANCEL);
    return ids;
}

// Wraps around the page's order; an id that is not on the page starts at the
// first target going forward and at the last one going backward.
static int focus_move(const std::vector<int>& order, int id, int delta) {
    if (order.empty()) return ID_NONE;
    int at = -1;
    for (size_t i = 0; i < order.size(); i++)
        if (order[i] == id) at = (int)i;
    if (at < 0) return delta >= 0 ? order.front() : order.back();
    int n = (int)order.size();
    int next = (at + delta) % n;
    if (next < 0) next += n;
    return order[next];
}

enum ui_event {
    event_none = 0,
    event_activate,
    event_dismiss,
};

struct key_result {
    int focus;
    ui_event event;
};

// The wizard's keyboard state machine, pure over the page's focus order.
// Escape dismisses the wizard except while an installation runs, mirroring
// the close button which is ignored on the busy page.
static key_result key_handle(const std::vector<int>& order, int focus, UINT vk, bool shift, bool repeat,
                             int page) {
    key_result r = {focus, event_none};
    switch (vk) {
    case VK_TAB: r.focus = focus_move(order, focus, shift ? -1 : 1); break;
    case VK_LEFT:
    case VK_UP: r.focus = focus_move(order, focus, -1); break;
    case VK_RIGHT:
    case VK_DOWN: r.focus = focus_move(order, focus, 1); break;
    case VK_HOME: r.focus = order.empty() ? ID_NONE : order.front(); break;
    case VK_END: r.focus = order.empty() ? ID_NONE : order.back(); break;
    case VK_RETURN:
    case VK_SPACE:
        if (!repeat && focus != ID_NONE && page != PAGE_BUSY) r.event = event_activate;
        break;
    case VK_ESCAPE:
        if (page != PAGE_BUSY) r.event = event_dismiss;
        break;
    default: break;
    }
    return r;
}

static ui_intent intent_of(int id) {
    switch (id) {
    case ID_NEXT: return intent_advance;
    case ID_CANCEL: return intent_cancel;
    case ID_BROWSE: return intent_browse;
    case ID_REMOVE: return intent_remove;
    case ID_FINISH: return intent_finish;
    case ID_CHK_SHORTCUT:
    case ID_CHK_SERVICE:
    case ID_CHK_RUN: return intent_toggle;
    default: return intent_none;
    }
}

// Pure page transition for the navigation intents. Advancing from the options
// page is the installation itself; run_install() moves the page to BUSY/DONE.
static int page_after(int page, ui_intent intent) {
    if (intent == intent_advance) {
        if (page == PAGE_WELCOME) return PAGE_PATH;
        if (page == PAGE_PATH) return PAGE_OPTIONS;
    }
    return page;
}

static const wchar_t* control_name(int page, int id) {
    switch (id) {
    case ID_NEXT: return page == PAGE_OPTIONS ? L"نصب" : L"بعدی";
    case ID_CANCEL: return L"انصراف";
    case ID_BROWSE: return L"تغییر پوشه‌ی نصب";
    case ID_REMOVE: return L"حذف نصب";
    case ID_FINISH: return L"پایان";
    case ID_CHK_SHORTCUT: return L"ساخت شورتکات در منوی استارت";
    case ID_CHK_SERVICE: return L"نصب سرویس نگهبان برای محافظت دائمی";
    case ID_CHK_RUN: return L"اجرای برنامه بعد از نصب";
    case ID_CHK_LOGIN: return L"اجرا در ورود به ویندوز (در سینی)";
    default: return L"";
    }
}

static void focus_ring(Graphics& g, const RectF& r) {
    float inset = 3.0f * g_scale;
    RectF ring(r.X - inset, r.Y - inset, r.Width + inset * 2, r.Height + inset * 2);
    GraphicsPath path;
    round_rect(path, ring, 13 * g_scale);
    Pen pen(Color(0x4C, 0x8D, 0xF6), 2.0f * g_scale);
    g.DrawPath(&pen, &path);
}

static void draw_checkbox(Graphics& g, const RectF& r, bool on) {
    fill_round(g, r, 6 * g_scale, on ? k_green : k_card_alt, on ? Color(0, 0, 0, 0) : k_border);
    if (on) {
        Pen pen(Color(255, 255, 255), 2.0f * g_scale);
        pen.SetStartCap(LineCapRound);
        pen.SetEndCap(LineCapRound);
        PointF pts[3] = {PointF(r.X + r.Width * 0.24f, r.Y + r.Height * 0.52f),
                         PointF(r.X + r.Width * 0.43f, r.Y + r.Height * 0.70f),
                         PointF(r.X + r.Width * 0.76f, r.Y + r.Height * 0.30f)};
        g.DrawLines(&pen, pts, 3);
    }
}

static void draw_button(Graphics& g, const RectF& r, const std::wstring& text, const Color& fill,
                        const Color& text_color, bool ghost) {
    fill_round(g, r, 10 * g_scale, ghost ? k_card_alt : fill, ghost ? k_border : Color(0, 0, 0, 0));
    label(g, text, RectF(r.X, r.Y + S(11), r.Width, S(24)), 13.5f, ghost ? k_text : text_color, true, true,
          StringAlignmentCenter);
}

// Cancel is offered only while it can actually be honoured: before the step that
// tears down an older install. Once the worker publishes a later step the button is
// withdrawn and the window says why, instead of accepting a click that cannot work.
static bool busy_cancel_possible() {
    if (!g_busy || g_job.removing) return false;
    if (g_cancel_requested.load()) return false;
    return ug_install_cancel_safe(g_install_phase);
}

static bool confirming_now() { return g_confirmer.armed != ug_confirm_action::none; }

// paint_dc takes a device context and the logical size, so the wizard can be drawn
// off screen by a harness without a window.
static void paint_dc(HDC dc, float w, float h) {
    Graphics g(dc);
    g.SetSmoothingMode(SmoothingModeAntiAlias);
    g.SetTextRenderingHint(TextRenderingHintClearTypeGridFit);
    geometry geo = layout(w, h);
    g.Clear(k_bg);

    label(g, L"UpdateGate", R(24, 14, 320, 34), 22, k_text, true);
    label(g, L"نصب‌کننده‌ی برنامه", R(geo.card.X, 46, geo.card.Width, 18), 12, k_sub, false, true,
          StringAlignmentFar);
    if (g_page <= PAGE_OPTIONS) {
        wchar_t counter[64];
        wsprintfW(counter, L"مرحله %d از 3", g_page + 1);
        label(g, counter, R(geo.card.X + geo.card.Width - 200, 18, 200, 20), 11, k_dim, false, true,
              StringAlignmentFar);
    }

    RectF card = R(geo.card.X, geo.card.Y, geo.card.Width, geo.card.Height);
    fill_round(g, card, 12 * g_scale, k_card, k_border);

    float x = inner_x(geo), cw = inner_w(geo);
    const bool confirming = confirming_now();
    if (g_page == PAGE_WELCOME) {
        if (installed()) {
            if (confirming) {
                // The consequences and the way back replace the welcome text for as
                // long as the red button is armed.
                label(g, ug_confirm_title(g_confirmer.armed), R(x, 96, cw, 46), 15, k_amber, true, true,
                      StringAlignmentFar);
                label(g, ug_confirm_body(g_confirmer.armed) + L"\n" + ug_confirm_undo(g_confirmer.armed),
                      R(x, 148, cw, 120), 12, k_text, false, true, StringAlignmentFar);
            } else {
                label(g, L"UpdateGate از قبل نصب شده است", R(x, 100, cw, 34), 19, k_text, true, true, StringAlignmentFar);
                label(g, L"اگر می‌خواهید پاکش کنید، دکمه‌ی قرمز را بزنید. با حذف نصب، آپدیت‌های ویندوز آزاد می‌شوند و سرویس نگهبان پاک می‌شود.",
                      R(x, 146, cw, 54), 12.5f, k_sub, false, true, StringAlignmentFar);
                label(g, L"مسیر نصب فعلی", R(x, 212, cw, 18), 11, k_dim, false, true, StringAlignmentFar);
                label(g, g_install_dir, R(x, 238, cw, 20), 12, k_sub, false, false, StringAlignmentFar);
            }
        } else {
            label(g, L"به UpdateGate خوش آمدید", R(x, 100, cw, 34), 20, k_text, true, true, StringAlignmentFar);
            label(g, L"این نصب‌کننده برنامه را روی این سیستم نصب می‌کند. بعد از نصب با یک دکمه می‌توانید آپدیت‌های ویندوز را قفل یا آزاد کنید و یک سرویس نگهبان هم اجازه نمی‌دهد ویندوز قفل را بشکند.",
                  R(x, 144, cw, 86), 12.5f, k_sub, false, true, StringAlignmentFar);
            label(g, L"نسخه " + app_version(), R(x, 240, cw, 18), 11, k_dim, false, true, StringAlignmentFar);
            label(g, L"فضای لازم: حدود 0.5 مگابایت", R(x, 262, cw, 18), 11, k_dim, false, true, StringAlignmentFar);
            label(g, L"مسیر نصب: " + g_install_dir, R(x, 284, cw, 18), 11, k_dim, false, false, StringAlignmentFar);
        }
    } else if (g_page == PAGE_PATH) {
        label(g, L"پوشه‌ی نصب", R(x, 100, cw, 30), 17, k_text, true, true, StringAlignmentFar);
        label(g, L"اگر جای دیگری می‌خواهید، با دکمه‌ی «تغییر» پوشه را انتخاب کنید. برنامه داخل زیرپوشه‌ای به نام UpdateGate نصب می‌شود.",
              R(x, 136, cw, 44), 12.5f, k_sub, false, true, StringAlignmentFar);
        RectF box = R(x, 196, cw, 54);
        fill_round(g, box, 10 * g_scale, k_card_alt, k_border);
        label(g, g_install_dir, RectF(box.X + S(14), box.Y + S(17), box.Width - S(190), S(22)), 12, k_text, false,
              false, StringAlignmentNear);
        label(g, L"حدود 0.5 مگابایت فضا لازم است.", R(x, 262, cw, 18), 11, k_dim, false, true, StringAlignmentFar);
    } else if (g_page == PAGE_OPTIONS) {
        label(g, L"گزینه‌های نصب", R(x, 100, cw, 30), 17, k_text, true, true, StringAlignmentFar);
        const wchar_t* rows[4] = {L"ساخت شورتکات در منوی استارت", L"نصب سرویس نگهبان برای محافظت دائمی",
                                  L"اجرای برنامه بعد از نصب", L"اجرا در ورود به ویندوز (در سینی)"};
        bool vals[4] = {opt_shortcut, opt_service, opt_run, opt_login};
        for (int i = 0; i < 4; i++) {
            RectF c = geo.chk[i];
            draw_checkbox(g, R(c.X, c.Y, c.Width, c.Height), vals[i]);
            if (g_has_focus && g_focus == ID_CHK_SHORTCUT + i) focus_ring(g, R(c.X, c.Y, c.Width, c.Height));
            label(g, rows[i], R(x, c.Y - 1, cw - 34, 26), 13, k_text, false, true, StringAlignmentFar);
        }
    } else if (g_page == PAGE_BUSY) {
        label(g, g_step, R(x, 120, cw, 30), 16, k_text, true, true, StringAlignmentFar);
        RectF bar = R(x, 196, cw, 10);
        fill_round(g, bar, 5 * g_scale, k_card_alt, Color(0, 0, 0, 0));
        if (g_percent > 0) {
            float pw = cw * (float)g_percent / 100.0f;
            fill_round(g, R(x, 196, pw < 10 ? 10 : pw, 10), 5 * g_scale, k_green, Color(0, 0, 0, 0));
        }
        wchar_t pct[32];
        wsprintfW(pct, L"%d%%", g_percent);
        label(g, pct, R(x, 216, cw, 20), 11, k_sub, false, true, StringAlignmentFar);
        if (g_job.removing) {
            label(g, L"حذف نصب یک مرحله‌ی واحد است و لغو ندارد؛ نتیجه‌ی تأییدشده در پایان نشان داده می‌شود.",
                  R(x, 240, cw, 44), 11.5f, k_dim, false, true, StringAlignmentFar);
        } else if (g_cancel_requested.load()) {
            label(g, L"در حال لغو…", R(x, 240, cw, 20), 11.5f, k_dim, false, true, StringAlignmentFar);
        } else if (busy_cancel_possible()) {
            label(g, L"لغو تا پیش از نوشتن فایل‌ها امن است.", R(x, 240, cw, 20), 11.5f, k_dim, false, true,
                  StringAlignmentFar);
        } else {
            label(g, L"لغو دیگر ممکن نیست: نسخه‌ی قبلی پاک شده و باید این نصب کامل شود.",
                  R(x, 240, cw, 44), 11.5f, k_dim, false, true, StringAlignmentFar);
        }
    } else {
        if (g_removing) {
            if (g_outcome == outcome::ok) {
                label(g, L"حذف کامل شد", R(x, 104, cw, 34), 20, k_green, true, true, StringAlignmentFar);
                label(g, L"آپدیت‌های ویندوز آزاد شدند و سرویس نگهبان پاک شد.", R(x, 146, cw, 44), 12.5f, k_sub,
                      false, true, StringAlignmentFar);
            } else {
                label(g, L"حذف کامل نشد", R(x, 104, cw, 34), 20, k_red, true, true, StringAlignmentFar);
                label(g, L"آپدیت‌ها آزاد نشدند؛ فایل‌ها حذف نشدند تا بتوانید خطا را برطرف و دوباره تلاش کنید.",
                      R(x, 146, cw, 44), 12.5f, k_sub, false, true, StringAlignmentFar);
            }
            // The verified outcome, not a sentence somebody typed: the exit code of
            // the --allow that ran and the start type the SCM holds afterwards.
            const bool verified = ug_restore_verified(g_verdict);
            label(g, ug_restore_line(g_verdict), R(x, 186, cw, 36), 11, verified ? k_green : k_amber, false, true,
                  StringAlignmentFar);
        } else if (g_outcome == outcome::cancelled) {
            label(g, L"نصب لغو شد", R(x, 104, cw, 34), 20, k_amber, true, true, StringAlignmentFar);
            label(g, L"هیچ تغییری روی سیستم اعمال نشد. هر وقت خواستید دوباره همین نصب‌کننده را اجرا کنید.",
                  R(x, 146, cw, 44), 12.5f, k_sub, false, true, StringAlignmentFar);
        } else if (g_outcome == outcome::ok) {
            label(g, L"نصب کامل شد", R(x, 104, cw, 34), 20, k_green, true, true, StringAlignmentFar);
            label(g, L"UpdateGate نصب شد و از منوی استارت هم اجرا می‌شود.", R(x, 146, cw, 44), 12.5f, k_sub,
                  false, true, StringAlignmentFar);
            label(g, g_install_dir, R(x, 174, cw, 20), 11.5f, k_dim, false, false, StringAlignmentFar);
            if (opt_service)
                label(g, L"سرویس نگهبان فعال است و قفل را نگه می‌دارد.", R(x, 200, cw, 20), 11.5f, k_dim,
                      false, true, StringAlignmentFar);
        } else {
            label(g, L"نصب کامل نشد", R(x, 104, cw, 34), 20, k_red, true, true, StringAlignmentFar);
            label(g, L"برخی مراحل نصب ناموفق بود. جزئیات زیر را ببینید و دوباره تلاش کنید.",
                  R(x, 146, cw, 44), 12.5f, k_sub, false, true, StringAlignmentFar);
        }
        if (g_outcome == outcome::failed && !g_note.empty()) {
            std::wstring note = g_note;
            while (!note.empty() && (note.back() == L'\r' || note.back() == L'\n')) note.pop_back();
            label(g, note, R(x, 226, cw, 76), 11, k_red, false, true, StringAlignmentFar);
        }
    }

    float bw = 150, bh = 44;
    if (g_page != PAGE_BUSY) {
        std::wstring primary_text = L"بعدی";
        Color primary_fill = k_green;
        if (g_page == PAGE_WELCOME && installed()) {
            primary_text = confirming ? ug_confirm_armed_label(g_confirmer.armed) : L"حذف نصب";
            primary_fill = k_red;
        }
        if (g_page == PAGE_OPTIONS) primary_text = L"نصب";
        if (g_page == PAGE_DONE) primary_text = L"پایان";
        if (g_hover == ID_NEXT || g_hover == ID_REMOVE || g_hover == ID_FINISH) {
            primary_fill = Color(min(255, primary_fill.GetR() + 18), min(255, primary_fill.GetG() + 18),
                                 min(255, primary_fill.GetB() + 18));
        }
        RectF next = R(geo.next.X, geo.next.Y, bw, bh);
        draw_button(g, next, primary_text, primary_fill, Color(255, 255, 255), false);
        if (g_has_focus && (g_focus == ID_NEXT || g_focus == ID_REMOVE || g_focus == ID_FINISH))
            focus_ring(g, next);
        if (g_page != PAGE_DONE) {
            RectF cancel = R(geo.cancel.X, geo.cancel.Y, bw, bh);
            draw_button(g, cancel, confirming ? L"لغو" : L"انصراف", k_card, k_text, true);
            if (g_has_focus && g_focus == ID_CANCEL) focus_ring(g, cancel);
        }
        if (g_page == PAGE_PATH && !confirming) {
            RectF browse = R(geo.browse.X, geo.browse.Y, geo.browse.Width, geo.browse.Height);
            draw_button(g, browse, L"تغییر…", k_card, k_text, true);
            if (g_has_focus && g_focus == ID_BROWSE) focus_ring(g, browse);
        }
    } else if (busy_cancel_possible()) {
        RectF cancel = R(geo.cancel.X, geo.cancel.Y, bw, bh);
        draw_button(g, cancel, L"انصراف", k_card, k_text, true);
        if (g_has_focus && g_focus == ID_CANCEL) focus_ring(g, cancel);
    } else if (!g_job.removing && !g_cancel_requested.load()) {
        label(g, L"این مرحله قابل لغو نیست", R(geo.card.X, geo.next.Y + 8, 300, 28), 11.5f, k_dim, false, true,
              StringAlignmentNear);
    }
}

// The window wrapper for the real paint path.
static void paint(HWND hwnd, HDC dc) {
    RECT client = {};
    GetClientRect(hwnd, &client);
    paint_dc(dc, (float)client.right / g_scale, (float)client.bottom / g_scale);
}

// Page changes recompute the keyboard order and the optional screen-reader
// names; nothing else in the window depends on either.
static void annotate_controls(HWND hwnd) {
    // Every id the wizard can show is annotated on every page, with an empty
    // name for the ones this page does not use, so a page change clears them.
    static const int k_all_ids[] = {ID_NEXT, ID_CANCEL, ID_BROWSE, ID_REMOVE, ID_FINISH,
                                    ID_CHK_SHORTCUT, ID_CHK_SERVICE, ID_CHK_RUN, ID_CHK_LOGIN};
    ug_acc_region regions[9];
    int count = 0;
    for (int id : k_all_ids) {
        bool on_page = false;
        for (int focused : g_focus_order)
            if (focused == id) on_page = true;
        regions[count].child_id = id;
        regions[count].name = on_page ? control_name(g_page, id) : L"";
        regions[count].role = id >= ID_CHK_SHORTCUT ? ROLE_SYSTEM_CHECKBUTTON : ROLE_SYSTEM_PUSHBUTTON;
        count++;
    }
    ug_acc_annotate(hwnd, regions, count);
}

static void sync_focus(HWND hwnd) {
    g_focus_order = focus_ids(g_page, g_page == PAGE_BUSY ? false : installed());
    g_focus = g_focus_order.empty() ? ID_NONE : g_focus_order.front();
    annotate_controls(hwnd);
    InvalidateRect(hwnd, nullptr, FALSE);
}

static void set_page(HWND hwnd, int page) {
    g_page = page;
    sync_focus(hwnd);
}

static void choose_folder() {
    BROWSEINFOW bi = {};
    bi.lpszTitle = L"پوشه‌ی نصب را انتخاب کنید";
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
    PIDLIST_ABSOLUTE pidl = SHBrowseForFolderW(&bi);
    if (!pidl) return;
    wchar_t path[MAX_PATH] = {};
    if (SHGetPathFromIDListW(pidl, path)) {
        std::wstring dir = path;
        while (!dir.empty() && dir.back() == L'\\') dir.pop_back();
        size_t pos = dir.find_last_of(L'\\');
        std::wstring last = (pos == std::wstring::npos) ? dir : dir.substr(pos + 1);
        if (lstrcmpiW(last.c_str(), L"UpdateGate") != 0) dir += L"\\UpdateGate";
        if (!dir.empty()) {
            std::wstring why;
            if (install_path_secure(dir, why)) {
                g_install_dir = dir;
            } else {
                MessageBoxW(g_hwnd, why.c_str(), L"مسیر نصب امن نیست", MB_OK | MB_ICONWARNING);
            }
        }
    }
    CoTaskMemFree(pidl);
    InvalidateRect(g_hwnd, nullptr, FALSE);
    UpdateWindow(g_hwnd);
}

// The worker: runs the install or the removal and reports every step to the window.
// It never touches a GDI+ object, a window flag or a widget; after the last post it
// returns, so the UI thread owns everything the window shows.
static DWORD WINAPI setup_worker(void*) {
    if (g_job.removing) {
        g_job.ok = do_uninstall(g_job.log, g_job.verdict, [](ug_uninstall_step step, int percent) {
            PostMessageW(g_hwnd, WM_SETUP_PROGRESS, static_cast<WPARAM>(static_cast<int>(step)),
                         static_cast<LPARAM>(percent));
        });
    } else {
        g_job.ok = do_install_steps(g_job.want_service, g_job.want_shortcut, g_job.want_login,
                                    [](ug_install_step step) {
                                        PostMessageW(g_hwnd, WM_SETUP_PROGRESS,
                                                     static_cast<WPARAM>(static_cast<int>(step)),
                                                     static_cast<LPARAM>(ug_install_percent(step)));
                                    },
                                    []() { return g_cancel_requested.load(); }, g_job.log, g_job.cancelled);
    }
    PostMessageW(g_hwnd, WM_SETUP_DONE, 0, 0);
    return 0;
}

static void start_job(bool removing) {
    g_job = setup_job();
    g_job.removing = removing;
    g_job.want_service = opt_service;
    g_job.want_shortcut = opt_shortcut;
    g_job.want_login = opt_login;
    g_cancel_requested = false;
    g_removing = removing;
    g_confirmer.cancel();
    g_page = PAGE_BUSY;
    g_percent = 0;
    g_outcome = outcome::ok;
    g_note.clear();
    g_verdict = ug_restore_verdict();
    g_install_phase = ug_install_step::path;
    g_step = removing ? ug_uninstall_text(ug_uninstall_step::restore) : ug_install_text(ug_install_step::path);
    g_busy = true;
    InvalidateRect(g_hwnd, nullptr, TRUE);
    UpdateWindow(g_hwnd);
    g_thread = CreateThread(nullptr, 0, setup_worker, nullptr, 0, nullptr);
    // Without a thread the work still runs and still reports; the window would just
    // stop repainting for as long as it takes, which is the old behaviour, not a hang.
    if (!g_thread) setup_worker(nullptr);
}

static void run_install() { start_job(false); }

static void run_remove() { start_job(true); }

static void finish_and_close() {
    // The app runs unelevated now, so the "run it" option starts it as the person
    // who installed it: no second UAC prompt for a window that only reads the state.
    if (!g_removing && g_outcome == outcome::ok && opt_run && installed())
        ShellExecuteW(nullptr, L"open", app_path().c_str(), nullptr, g_install_dir.c_str(), SW_SHOWNORMAL);
    DestroyWindow(g_hwnd);
}

static int hit_test(float w, float h, float x, float y) {
    auto in = [&](const RectF& r) { return x >= r.X && x <= r.GetRight() && y >= r.Y && y <= r.GetBottom(); };
    geometry geo = layout(w, h);
    if (g_page != PAGE_BUSY) {
        if (in(geo.next)) return primary_id(g_page, installed());
        if (g_page != PAGE_DONE && in(geo.cancel)) return ID_CANCEL;
        if (g_page == PAGE_PATH && !confirming_now() && in(geo.browse)) return ID_BROWSE;
    } else if (busy_cancel_possible() && in(geo.cancel)) {
        return ID_CANCEL;
    }
    if (g_page == PAGE_OPTIONS) {
        for (int i = 0; i < 4; i++)
            if (in(row_rect(geo, i))) return ID_CHK_SHORTCUT + i;
    }
    return ID_NONE;
}

// One activation path for the mouse, Tab+Enter and Space.
static void activate_selected(HWND hwnd) {
    const ui_intent intent = intent_of(g_focus);
    // Every activation goes through the confirmation first: a destructive action is
    // only armed, and a second activation of the same control within the timeout
    // runs it. Any other activation cancels the arm and does nothing else, so the
    // panel never turns an "escape" click into an action.
    const ug_confirm_action action = intent == intent_remove ? ug_confirm_action::uninstall : ug_confirm_action::none;
    const ug_confirm_event event = g_confirmer.click(action, static_cast<long long>(GetTickCount64()));
    if (event == ug_confirm_event::armed || event == ug_confirm_event::disarmed) {
        InvalidateRect(hwnd, nullptr, FALSE);
        return;
    }
    switch (intent) {
    case intent_advance:
        if (g_page == PAGE_OPTIONS) run_install();
        else set_page(hwnd, page_after(g_page, intent_advance));
        return;
    case intent_cancel:
        DestroyWindow(hwnd);
        return;
    case intent_browse:
        choose_folder();
        return;
    case intent_remove:
        run_remove();
        return;
    case intent_finish:
        finish_and_close();
        return;
    case intent_toggle: {
        bool* targets[4] = {&opt_shortcut, &opt_service, &opt_run, &opt_login};
        int at = g_focus - ID_CHK_SHORTCUT;
        if (at >= 0 && at < 4) *targets[at] = !*targets[at];
        InvalidateRect(hwnd, nullptr, FALSE);
        return;
    }
    default:
        return;
    }
}

static LRESULT WINAPI proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(hwnd, &ps);
        paint(hwnd, dc);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_CREATE:
        sync_focus(hwnd);
        // Drives the confirmation timeout only; progress arrives as messages.
        SetTimer(hwnd, 1, 1000, nullptr);
        return 0;
    case WM_TIMER:
        if (g_confirmer.expired(static_cast<long long>(GetTickCount64()))) InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    case WM_SIZE:
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    // The wizard handles its own Tab/arrow/Enter navigation, so a dialog manager
    // must not consume those keys if this window is ever placed in one.
    case WM_GETDLGCODE:
        return DLGC_WANTALLKEYS | DLGC_WANTARROWS | DLGC_WANTTAB;
    case WM_SETFOCUS:
        if (g_focus_order.empty()) g_focus = ID_NONE;
        else if (g_focus == ID_NONE) g_focus = g_focus_order.front();
        g_has_focus = true;
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    case WM_KILLFOCUS:
        g_has_focus = false;
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    case WM_KEYDOWN: {
        key_result key = key_handle(g_focus_order, g_focus, (UINT)wp, (GetKeyState(VK_SHIFT) & 0x8000) != 0,
                                    (lp & 0x40000000) != 0, g_page);
        if (key.event == event_activate) activate_selected(hwnd);
        else if (key.event == event_dismiss) DestroyWindow(hwnd);
        if (key.focus != g_focus) {
            g_focus = key.focus;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }
    case WM_SETUP_PROGRESS: {
        const int phase = static_cast<int>(wp);
        g_percent = static_cast<int>(lp);
        if (g_job.removing) {
            g_step = ug_uninstall_text(static_cast<ug_uninstall_step>(phase));
        } else {
            g_install_phase = static_cast<ug_install_step>(phase);
            g_step = ug_install_text(g_install_phase);
            // A cancel that arrived after the last cancellable boundary cannot be
            // honoured; drop it here so the window stops claiming it is cancelling.
            if (g_cancel_requested.load() && !ug_install_cancel_safe(g_install_phase)) g_cancel_requested = false;
        }
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    }
    case WM_SETUP_DONE: {
        if (g_thread) {
            WaitForSingleObject(g_thread, 5000);
            CloseHandle(g_thread);
            g_thread = nullptr;
        }
        g_busy = false;
        g_percent = 100;
        g_note = g_job.log;
        g_verdict = g_job.verdict;
        g_outcome = g_job.cancelled ? outcome::cancelled : (g_job.ok ? outcome::ok : outcome::failed);
        set_page(hwnd, PAGE_DONE);
        return 0;
    }
    case WM_DPICHANGED: {
        g_scale = (float)LOWORD(wp) / 96.0f;
        const RECT* suggested = reinterpret_cast<const RECT*>(lp);
        SetWindowPos(hwnd, nullptr, suggested->left, suggested->top, suggested->right - suggested->left,
                     suggested->bottom - suggested->top, SWP_NOZORDER | SWP_NOACTIVATE);
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    }
    case WM_MOUSEMOVE: {
        RECT client = {};
        GetClientRect(hwnd, &client);
        float x = (float)GET_X_LPARAM(lp) / g_scale, y = (float)GET_Y_LPARAM(lp) / g_scale;
        int hover = hit_test(client.right / g_scale, client.bottom / g_scale, x, y);
        if (hover != g_hover) {
            g_hover = hover;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }
    case WM_LBUTTONUP: {
        RECT client = {};
        GetClientRect(hwnd, &client);
        float x = (float)GET_X_LPARAM(lp) / g_scale, y = (float)GET_Y_LPARAM(lp) / g_scale;
        int id = hit_test(client.right / g_scale, client.bottom / g_scale, x, y);
        if (id == ID_NONE) return 0;
        g_focus = id;
        activate_selected(hwnd);
        return 0;
    }
    case WM_CLOSE:
        if (g_page == PAGE_BUSY) {
            // Closing would abandon a worker mid-install; offer the cancel that the
            // worker can honour instead of hiding the work behind a dead window.
            if (busy_cancel_possible()) g_cancel_requested = true;
            return 0;
        }
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        if (g_thread) {
            WaitForSingleObject(g_thread, 5000);
            CloseHandle(g_thread);
            g_thread = nullptr;
        }
        ug_acc_shutdown();
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

int run_gui() {
    GdiplusStartupInput in;
    ULONG_PTR token = 0;
    GdiplusStartup(&token, &in, nullptr);
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    WNDCLASSEXW wc = {sizeof(wc)};
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = proc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hIcon = LoadIconW(wc.hInstance, MAKEINTRESOURCEW(1));
    wc.hIconSm = wc.hIcon;
    wc.lpszClassName = L"UpdateGateSetup";
    RegisterClassExW(&wc);

    const DWORD style = WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_THICKFRAME | WS_POPUP;
    const UINT dpi = GetDpiForSystem();
    g_scale = dpi / 96.0f;
    RECT rc = {0, 0, (LONG)(640 * g_scale), (LONG)(448 * g_scale)};
    AdjustWindowRectExForDpi(&rc, style, FALSE, 0, dpi);
    g_hwnd = CreateWindowExW(0, L"UpdateGateSetup", L"نصب UpdateGate", style, CW_USEDEFAULT, CW_USEDEFAULT,
                             rc.right - rc.left, rc.bottom - rc.top, nullptr, nullptr, wc.hInstance, nullptr);
    if (!g_hwnd) return 1;
    BOOL dark = TRUE;
    DwmSetWindowAttribute(g_hwnd, 20, &dark, sizeof(dark));
    DWORD corners = 2;
    DwmSetWindowAttribute(g_hwnd, 33, &corners, sizeof(corners));
    ShowWindow(g_hwnd, SW_SHOWDEFAULT);
    UpdateWindow(g_hwnd);
    SetFocus(g_hwnd);
    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    ug_acc_shutdown();
    CoUninitialize();
    GdiplusShutdown(token);
    return 0;
}

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    std::wstring arg = (argv && argc > 1) ? std::wstring(argv[1]) : L"";
    if (argv) LocalFree(argv);

    load_install_dir();
    if (arg == L"--install" || arg == L"--uninstall") {
        CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        std::wstring log;
        bool ok = false;
        if (arg == L"--install") {
            ok = do_install(log);
        } else {
            ug_restore_verdict verdict;
            ok = do_uninstall(log, verdict, nullptr);
        }
        CoUninitialize();
        return ok ? 0 : 1;
    }
    if (arg == L"--status") return installed() ? 0 : 1;
    return run_gui();
}