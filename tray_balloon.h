// language: C++, file: tray_balloon.h, target: Windows 10/11 x64, MSVC
// The balloon sequence, with the shell call injected so a harness can record it.
//
// Why it exists: 1.2.4 sent the balloon and then a second NIM_MODIFY with an empty
// szInfo, "so a later NIM_MODIFY does not re-show an old alert". On Windows 11 that
// second call closes the balloon before the shell renders it: Shell_NotifyIcon
// returned TRUE, the window recorded the announcement, and nothing appeared on
// screen. The clear is not needed for its stated purpose either - only a NIM_MODIFY
// that carries NIF_INFO shows a balloon, so text left in the icon's record cannot
// re-show itself. The record is emptied only when the balloon is over: the person
// interacted with the icon, or the icon is going away.
#ifndef UG_TRAY_BALLOON_H
#define UG_TRAY_BALLOON_H

#include <windows.h>
#include <shellapi.h>

// What the sequence remembers about the shell's side of the icon: whether a balloon
// is in its record, and which episode that balloon belongs to.
struct ug_balloon_state {
    bool shown = false;
    long long episode = 0;
};

// One balloon for one episode. A new episode replaces the balloon in place: one
// NIM_MODIFY carrying NIF_INFO and the new text, with no clear before it. A repeat
// of the episode already on screen sends nothing, so a poll that lost its in-memory
// record cannot show the same alert twice. A refused call is not remembered, so the
// caller can retry the same episode - ui.cpp marks the announcement only when this
// returns true.
template <class Send>
bool ug_balloon_announce(ug_balloon_state& state, const NOTIFYICONDATAW& base, long long episode,
                         const wchar_t* title, const wchar_t* text, Send send) {
    if (episode <= 0) return false;
    if (state.shown && state.episode == episode) return false;
    NOTIFYICONDATAW nid = base;
    nid.uFlags = NIF_INFO;
    nid.dwInfoFlags = NIIF_WARNING;
    lstrcpynW(nid.szInfoTitle, title, ARRAYSIZE(nid.szInfoTitle));
    lstrcpynW(nid.szInfo, text, ARRAYSIZE(nid.szInfo));
    if (!send(NIM_MODIFY, nid)) return false;
    state.shown = true;
    state.episode = episode;
    return true;
}

// The person interacted with the icon: the balloon is over. One call, and nothing
// follows it.
template <class Send>
void ug_balloon_dismiss(ug_balloon_state& state, const NOTIFYICONDATAW& base, Send send) {
    if (!state.shown) return;
    NOTIFYICONDATAW nid = base;
    nid.uFlags = NIF_INFO;
    nid.szInfoTitle[0] = L'\0';
    nid.szInfo[0] = L'\0';
    send(NIM_MODIFY, nid);
    state.shown = false;
}

// The icon is going away: empty the record, then remove the icon. NIM_DELETE takes
// the balloon with it, but the record is emptied first so a shell that keeps the
// text for a moment cannot show it for an icon that no longer exists.
template <class Send>
void ug_balloon_shutdown(ug_balloon_state& state, const NOTIFYICONDATAW& base, Send send) {
    ug_balloon_dismiss(state, base, send);
    NOTIFYICONDATAW nid = base;
    send(NIM_DELETE, nid);
}

#endif
