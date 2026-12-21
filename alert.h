// language: C++, file: alert.h, target: Windows 10/11 x64, MSVC
// The partial-state alert: the episode counter the guard advances on every
// enforcement pass, the one intervention line an episode writes, and the
// announcement record that keeps the window from notifying twice for it.
#pragma once

#include <string>
#include <vector>

// "More than two enforcement passes": the third consecutive partial measurement
// opens an episode. Two passes are the guard's normal settling time after a
// change, so an alert that fires sooner would fire on every block.
extern const int k_partial_alert_after_passes;

struct partial_alert_state {
    int consecutive = 0;  // enforcement passes that measured partial, in a row
    bool episode = false; // an episode is open: the banner is up and the line is logged
    long long since = 0;  // unix seconds the open episode started
    std::vector<std::wstring> items;  // what is wrong now, named for the banner
};

struct partial_alert_decision {
    bool opened = false;   // this pass opened a new episode
    bool cleared = false;  // this pass ended the open episode
    bool changed = false;  // the persisted state has to be written
};

// One enforcement pass. Pure: the caller measures, this decides. An episode opens
// once per run of partial passes, so a condition that persists for hours is one
// line and one notification, not one per pass. Every mutation of the state marks it
// changed: the guard reloads the file on each pass, so a counter that is only kept
// in memory restarts at zero and the threshold is never reached.
partial_alert_decision partial_alert_step(partial_alert_state& state, bool partial,
                                      const std::vector<std::wstring>& items, long long now);

// One guard pass over the persisted episode: load, step, save when the state
// changed, and write the one intervention line an opening episode produces. The
// guard calls this, and so does the regression harness, so the load -> step -> save
// cycle the product runs is the cycle the test runs.
partial_alert_decision partial_alert_pass(bool partial, const std::vector<std::wstring>& items,
                                          long long now);

partial_alert_state load_partial_alert();
bool save_partial_alert(const partial_alert_state& state);

// The window's half of the same episode: one announcement per episode, remembered
// across restarts, so a guard restart cannot re-notify for a condition the person
// has already been shown.
bool partial_alert_announced(long long since);
bool partial_alert_mark_announced(long long since);
