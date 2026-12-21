// language: C++, file: ui_common.h, target: Windows 10/11 x64, MSVC
// The palette and the drawing primitives the app window (ui.cpp) and the installer
// wizard (setup_ui.cpp) share. Header-only and inline: each image is built from one
// translation unit and the harnesses include the modules directly, so a header keeps
// the two copies from drifting without adding a translation unit or a library.
//
// Every function takes the display scale explicitly instead of reading a global, so
// each window keeps its own g_scale and the primitives stay pure.
#pragma once

#include <dwmapi.h>
#include <gdiplus.h>
#include <string>
#include <windows.h>

namespace ug_ui {

// The palette. The wizard used to carry its own copy, in which the app's k_dim_a
// was called k_dim; there is one name per colour now.
inline const Gdiplus::Color k_bg(0x0B, 0x0D, 0x10);
inline const Gdiplus::Color k_card(0x12, 0x16, 0x1C);
inline const Gdiplus::Color k_card_alt(0x17, 0x1C, 0x24);
inline const Gdiplus::Color k_border(0x24, 0x2A, 0x34);
inline const Gdiplus::Color k_text(0xE7, 0xEB, 0xF1);
inline const Gdiplus::Color k_sub(0x8C, 0x95, 0xA4);
inline const Gdiplus::Color k_green(0x2B, 0xD5, 0x76);
inline const Gdiplus::Color k_red(0xE5, 0x48, 0x4D);
inline const Gdiplus::Color k_amber(0xF2, 0xA6, 0x3B);
inline const Gdiplus::Color k_amber_soft(0x3A, 0x2C, 0x14);
inline const Gdiplus::Color k_blue(0x4C, 0x8D, 0xF6);
inline const Gdiplus::Color k_dim(0x3A, 0x41, 0x4D);
inline const Gdiplus::Color k_dim_a(0x6C, 0x76, 0x86);

// The DPI the layout is written in. Everything is laid out in these logical pixels
// and converted to device pixels only while painting.
inline constexpr float k_dpi_base = 96.0f;

// Logical (96-DPI) pixels in, device pixels out.
inline float scale_px(float value, float scale) { return value * scale; }

inline Gdiplus::RectF scaled_rect(float x, float y, float w, float h, float scale) {
    return Gdiplus::RectF(scale_px(x, scale), scale_px(y, scale), scale_px(w, scale), scale_px(h, scale));
}

inline void round_rect(Gdiplus::GraphicsPath& path, const Gdiplus::RectF& r, float radius) {
    const float d = radius * 2;
    path.AddArc(r.X, r.Y, d, d, 180.0f, 90.0f);
    path.AddArc(r.GetRight() - d, r.Y, d, d, 270.0f, 90.0f);
    path.AddArc(r.GetRight() - d, r.GetBottom() - d, d, d, 0.0f, 90.0f);
    path.AddArc(r.X, r.GetBottom() - d, d, d, 90.0f, 90.0f);
    path.CloseFigure();
}

inline void fill_round(Gdiplus::Graphics& g, const Gdiplus::RectF& r, float radius, const Gdiplus::Color& fill,
                       const Gdiplus::Color& border) {
    Gdiplus::GraphicsPath path;
    round_rect(path, r, radius);
    Gdiplus::SolidBrush brush(fill);
    g.FillPath(&brush, &path);
    if (border.GetA() > 0) {
        Gdiplus::Pen pen(border, 1.0f);
        g.DrawPath(&pen, &path);
    }
}

inline void label(Gdiplus::Graphics& g, const std::wstring& text, const Gdiplus::RectF& r, float size, float scale,
                  const Gdiplus::Color& color, bool bold = false, bool rtl = false,
                  Gdiplus::StringAlignment align = Gdiplus::StringAlignmentNear) {
    Gdiplus::FontFamily family(L"Segoe UI");
    Gdiplus::Font font(&family, size * scale, bold ? Gdiplus::FontStyleBold : Gdiplus::FontStyleRegular,
                       Gdiplus::UnitPixel);
    Gdiplus::StringFormat fmt;
    fmt.SetAlignment(align);
    fmt.SetLineAlignment(Gdiplus::StringAlignmentNear);
    if (rtl) fmt.SetFormatFlags(Gdiplus::StringFormatFlagsDirectionRightToLeft);
    Gdiplus::SolidBrush brush(color);
    g.DrawString(text.c_str(), (INT)text.size(), &font, r, &fmt, &brush);
}

inline void dot(Gdiplus::Graphics& g, float x, float y, float radius, float scale, const Gdiplus::Color& color) {
    Gdiplus::SolidBrush brush(color);
    g.FillEllipse(&brush, scale_px(x, scale) - scale_px(radius, scale), scale_px(y, scale) - scale_px(radius, scale),
                  scale_px(radius * 2, scale), scale_px(radius * 2, scale));
}

// The keyboard focus ring: a rounded outline just outside the control, so it never
// covers the control's own border.
inline void focus_ring(Gdiplus::Graphics& g, const Gdiplus::RectF& r, float radius, float scale,
                       const Gdiplus::Color& color) {
    const float inset = 3.0f * scale;
    const Gdiplus::RectF ring(r.X - inset, r.Y - inset, r.Width + inset * 2, r.Height + inset * 2);
    Gdiplus::GraphicsPath path;
    round_rect(path, ring, radius * scale);
    Gdiplus::Pen pen(color, 2.0f * scale);
    g.DrawPath(&pen, &path);
}

// The dark title bar and rounded corners both windows ask for. The attribute ids are
// pinned here because the SDK headers this project builds against do not all name
// them: 20 is DWMWA_USE_IMMERSIVE_DARK_MODE (19 on Windows 10 20H1 and earlier, which
// is why the value is written out rather than taken from the header) and 33 is
// DWMWA_WINDOW_CORNER_PREFERENCE, whose DWMWCP_ROUND is 2.
inline constexpr DWORD k_dwm_use_dark_mode = 20;
inline constexpr DWORD k_dwm_corner_preference = 33;
inline constexpr DWORD k_dwm_corner_round = 2;

inline void apply_dark_frame(HWND hwnd) {
    BOOL dark = TRUE;
    DwmSetWindowAttribute(hwnd, k_dwm_use_dark_mode, &dark, sizeof(dark));
    DWORD corners = k_dwm_corner_round;
    DwmSetWindowAttribute(hwnd, k_dwm_corner_preference, &corners, sizeof(corners));
}

} // namespace ug_ui
