// language: C++, file: log.h, target: Windows 10/11 x64, MSVC
// The guard log (one line per event, rotated at 1 MiB), the intervention trail
// that makes a tamper loop visible as a growing count, and the console writer the
// command line and the progress lines share.
#pragma once

#include <windows.h>
#include <string>

// Every corrective change the gate makes after the fact is one compact log line:
//   intervention kind=re-disable target=service:wuauserv count=3
// The count field is how many times the same kind and target appear in the retained
// log, so a tamper loop is visible as a growing number instead of an unreadable wall
// of identical lines. Restore actions are recorded too (kind=re-enable), which is
// the "re-enabled something" trail. --status and the window show the latest line.
struct intervention {
    std::wstring kind;
    std::wstring target;
    int count = 0;
    std::wstring when;  // HH:MM:SS from the log prefix
};

void log_line(const wchar_t* text);
void log_failure(const wchar_t* op, DWORD code);
std::wstring intervention_line(const wchar_t* kind, const std::wstring& target, int count);
int count_interventions(const wchar_t* kind, const std::wstring& target);
void log_intervention(const wchar_t* kind, const std::wstring& target);
// Reads the newest line out of one log text. Kept separate from the file reads so
// the window can reuse the text it already loaded for its log tail.
bool last_intervention_in(const std::wstring& text, intervention& out);
bool read_last_intervention(intervention& out);

// Console output: UTF-16 when stdout is a console, UTF-8 when it is a pipe.
void out(const std::wstring& text);
