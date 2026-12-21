// language: C++, file: proc.cpp, target: Windows 10/11 x64, MSVC
// Process-level plumbing: this image's own path, the guard's stop flag and a
// child process whose output is captured.
#include "proc.h"

#include <string>
#include <vector>

volatile bool g_svc_stop = false;

std::wstring g_exe_path;

static const DWORD k_run_timeout_ms = 120000;
static const size_t k_run_output_cap = 4u << 20;

static void drain_pipe(HANDLE rd, std::string& out, size_t& drained) {
    char buf[8192];
    for (;;) {
        DWORD avail = 0;
        if (!PeekNamedPipe(rd, nullptr, 0, nullptr, &avail, nullptr) || avail == 0) return;
        DWORD want = avail < sizeof(buf) ? avail : (DWORD)sizeof(buf);
        DWORD got = 0;
        if (!ReadFile(rd, buf, want, &got, nullptr) || got == 0) return;
        drained += got;
        if (out.size() < k_run_output_cap) out.append(buf, got);
        if (drained >= k_run_output_cap * 2) return;
    }
}

bool run_capture(const std::wstring& command, std::string& out, DWORD* exit_code) {
    if (exit_code) *exit_code = (DWORD)-1;
    SECURITY_ATTRIBUTES sa = {sizeof(sa), nullptr, TRUE};
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return false;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    HANDLE job = CreateJobObjectW(nullptr, nullptr);
    if (job) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = {};
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits))) {
            CloseHandle(job);
            job = nullptr;
        }
    }
    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = wr;
    si.hStdError = wr;
    si.hStdInput = nullptr;
    PROCESS_INFORMATION pi = {};
    std::wstring cmdline = command;
    BOOL ok = CreateProcessW(nullptr, cmdline.data(), nullptr, nullptr, TRUE,
                              CREATE_NO_WINDOW | CREATE_SUSPENDED, nullptr, nullptr, &si, &pi);
    CloseHandle(wr);
    if (!ok) {
        CloseHandle(rd);
        if (job) CloseHandle(job);
        return false;
    }
    if (job) AssignProcessToJobObject(job, pi.hProcess);
    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);

    std::string captured;
    size_t drained = 0;
    ULONGLONG started = GetTickCount64();
    bool exited = false;
    for (;;) {
        drain_pipe(rd, captured, drained);
        if (WaitForSingleObject(pi.hProcess, 25) == WAIT_OBJECT_0) { exited = true; break; }
        if (g_svc_stop || GetTickCount64() - started > k_run_timeout_ms) break;
    }
    if (!exited) {
        TerminateProcess(pi.hProcess, (UINT)-1);
        WaitForSingleObject(pi.hProcess, 5000);
    }
    drain_pipe(rd, captured, drained);
    DWORD code = (DWORD)-1;
    GetExitCodeProcess(pi.hProcess, &code);
    if (exit_code) *exit_code = exited ? code : (DWORD)-1;
    CloseHandle(pi.hProcess);
    if (job) CloseHandle(job);
    CloseHandle(rd);
    out.swap(captured);
    return exited;
}

std::wstring ansi_to_wide(const std::string& s) {
    int need = MultiByteToWideChar(CP_OEMCP, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring out(need, L'\0');
    MultiByteToWideChar(CP_OEMCP, 0, s.c_str(), (int)s.size(), out.data(), need);
    return out;
}
