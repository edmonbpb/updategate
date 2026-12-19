// language: C++, file: tray_click.h, target: Windows 10/11 x64, MSVC
// Decodes the tray icon callback into the one action it means.
//
// Why it exists: 1.2.0 compared the whole lParam against WM_LBUTTONUP. The shell
// does not send the bare message: up to 1.1.x the notification used
// NOTIFYICON_VERSION_0, where some shells pack the icon id into the high word
// (the live click arrived as 0x00010202 for icon 1), and a version-4 icon receives
// NIN_SELECT / NIN_KEYSELECT / WM_CONTEXTMENU instead of the mouse messages at all.
// The comparison therefore never matched, and a click left the window hidden while
// a hand-sent WM_LBUTTONUP woke it. The low word is the notification in every
// form, so it is the only part that is compared.
#ifndef UG_TRAY_CLICK_H
#define UG_TRAY_CLICK_H

#include <windows.h>
#include <shellapi.h>

enum class ug_tray_action : int {
    ignore = 0,       // mouse movement, button-down, anything that is not a click
    show_window = 1,  // left click, double click, keyboard select
    show_menu = 2,    // right click / context menu
};

// The notification code: LOWORD for the packed form and the bare legacy message.
inline unsigned ug_tray_notification(LPARAM lparam) {
    return static_cast<unsigned>(lparam) & 0xFFFFu;
}

inline ug_tray_action ug_tray_action_for(LPARAM lparam) {
    switch (ug_tray_notification(lparam)) {
    case WM_LBUTTONUP:      // legacy: the message alone
    case WM_LBUTTONDBLCLK:  // legacy: double click
    case NIN_SELECT:        // version 4: click
    case NIN_KEYSELECT:     // version 4: keyboard select
        return ug_tray_action::show_window;
    case WM_RBUTTONUP:      // legacy: right click
    case WM_CONTEXTMENU:    // version 4 (and Explorer's legacy context path)
        return ug_tray_action::show_menu;
    default:
        return ug_tray_action::ignore;
    }
}

// One dispatch point for the window procedure and for the harness that feeds both
// notification forms; the callbacks keep the window work out of this header.
template <class ShowWindow, class ShowMenu>
ug_tray_action ug_tray_dispatch(LPARAM lparam, ShowWindow show_window, ShowMenu show_menu) {
    const ug_tray_action action = ug_tray_action_for(lparam);
    if (action == ug_tray_action::show_window) show_window();
    else if (action == ug_tray_action::show_menu) show_menu();
    return action;
}

#endif
