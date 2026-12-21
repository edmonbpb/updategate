// language: C++, file: alert.cpp, target: Windows 10/11 x64, MSVC
// The partial-state alert state machine and its two small records in the data
// folder: the episode the guard keeps (partial_alert.ini) and the announcement the
// window keeps (alert.ack). Both are plain text, written through the same atomic
// replace as every other state file.
#include "alert.h"

#include "log.h"
#include "restore_handshake.h"
#include "state.h"

#include <string>
#include <vector>

const int k_partial_alert_after_passes = 2;

partial_alert_decision partial_alert_step(partial_alert_state& state, bool partial,
                                      const std::vector<std::wstring>& items, long long now) {
    partial_alert_decision step;
    if (!partial) {
        if (state.episode) {
            state.episode = false;
            state.since = 0;
            state.items.clear();
            step.cleared = true;
            step.changed = true;
        }
        // The counter is state too: a run of partial passes that ended without an
        // episode leaves a number on disk, and a reset that is not written would
        // make the next partial pass open an episode one pass early.
        if (state.consecutive != 0) {
            state.consecutive = 0;
            step.changed = true;
        }
        return step;
    }
    if (state.episode) {
        // Inside an open episode the counter is bookkeeping: the threshold has
        // already been crossed, so advancing it must not rewrite the file on every
        // pass. What this branch persists is the item list, because the banner names
        // what is wrong now, not what was wrong when the episode opened.
        if (state.consecutive < 1000000) state.consecutive++;
        if (state.items != items) {
            state.items = items;
            step.changed = true;
        }
        return step;
    }
    // No episode yet: the counter is the whole state, and the guard reloads this
    // file on every pass, so a counter kept only in memory restarts at zero and the
    // threshold is never reached (the 1.2.3 defect: the episode never opened).
    if (state.consecutive < 1000000) {
        state.consecutive++;
        step.changed = true;
    }
    if (state.consecutive > k_partial_alert_after_passes) {
        state.episode = true;
        state.since = now;
        state.items = items;
        step.opened = true;
    }
    return step;
}

partial_alert_decision partial_alert_pass(bool partial, const std::vector<std::wstring>& items,
                                          long long now) {
    partial_alert_state state = load_partial_alert();
    const partial_alert_decision step = partial_alert_step(state, partial, items, now);
    if (step.changed && !save_partial_alert(state)) {
        log_line(L"guard: the partial-state alert could not be recorded");
    }
    if (step.opened) {
        log_intervention(L"partial-alert", L"mode:partial");
        std::wstring detail = L"guard: partial state persisted for " + std::to_wstring(state.consecutive) +
                              L" enforcement passes:";
        for (const auto& item : state.items) detail += L" " + item;
        log_line(detail.c_str());
    }
    if (step.cleared) log_line(L"guard: partial state cleared; the alert episode is over");
    return step;
}

static const wchar_t* k_alert_leaf = L"partial_alert.ini";
static const wchar_t* k_ack_leaf = L"alert.ack";

partial_alert_state load_partial_alert() {
    partial_alert_state state;
    for (const auto& line : ug_split_lines(read_text(data_path(k_alert_leaf)))) {
        const size_t eq = line.find(L'=');
        if (eq == std::wstring::npos) continue;
        const std::wstring key = line.substr(0, eq);
        const std::wstring value = line.substr(eq + 1);
        long long number = 0;
        if (key == L"episode") {
            state.episode = value == L"1";
        } else if (key == L"since" && ug_parse_seconds(value, number)) {
            state.since = number;
        } else if (key == L"consecutive" && ug_parse_seconds(value, number)) {
            state.consecutive = (int)number;
        } else if (key == L"item" && !value.empty()) {
            state.items.push_back(value);
        }
    }
    if (!state.episode) {
        state.since = 0;
        state.items.clear();
    }
    return state;
}

bool save_partial_alert(const partial_alert_state& state) {
    if (!ensure_data_dir()) return false;
    std::wstring text = L"# UpdateGate partial-state alert - one episode per run of partial passes\r\n";
    text += std::wstring(L"episode=") + (state.episode ? L"1" : L"0") + L"\r\n";
    text += L"consecutive=" + std::to_wstring(state.consecutive) + L"\r\n";
    if (state.episode) {
        text += L"since=" + std::to_wstring(state.since) + L"\r\n";
        for (const auto& item : state.items) text += L"item=" + item + L"\r\n";
    }
    return write_text(data_path(k_alert_leaf), text);
}

bool partial_alert_announced(long long since) {
    if (since <= 0) return false;
    std::wstring text = read_text(data_path(k_ack_leaf));
    while (!text.empty() && (text.back() == L'\r' || text.back() == L'\n' || text.back() == L' ')) text.pop_back();
    long long announced = 0;
    return ug_parse_seconds(text, announced) && announced == since;
}

bool partial_alert_mark_announced(long long since) {
    if (since <= 0 || !ensure_data_dir()) return false;
    return write_text(data_path(k_ack_leaf), std::to_wstring(since) + L"\r\n");
}
