// language: C++, file: unique_handle.h, target: Windows 10/11 x64, MSVC
// The three handle types this code opens and closes by hand, wrapped so every exit
// path closes them exactly once: kernel handles (HANDLE), registry keys (HKEY) and
// service manager handles (SC_HANDLE). Header-only and dependency-free; the audit
// suggested wil::unique_handle, and this is the same idea in about forty lines.
#pragma once

#include <windows.h>

namespace ug {

// A kernel handle. nullptr and INVALID_HANDLE_VALUE are both "empty", because
// CreateEvent returns the first and CreateFile the second.
class unique_handle {
public:
    unique_handle() = default;
    explicit unique_handle(HANDLE handle) : handle_(handle) {}
    ~unique_handle() { reset(); }

    unique_handle(const unique_handle&) = delete;
    unique_handle& operator=(const unique_handle&) = delete;
    unique_handle(unique_handle&& other) noexcept : handle_(other.release()) {}
    unique_handle& operator=(unique_handle&& other) noexcept {
        if (this != &other) reset(other.release());
        return *this;
    }

    HANDLE get() const { return handle_; }
    explicit operator bool() const { return handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE; }

    HANDLE release() {
        HANDLE handle = handle_;
        handle_ = nullptr;
        return handle;
    }

    void reset(HANDLE handle = nullptr) {
        if (handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE) CloseHandle(handle_);
        handle_ = handle;
    }

    // For the APIs that hand a handle back through a pointer.
    HANDLE* put() {
        reset();
        return &handle_;
    }

private:
    HANDLE handle_ = nullptr;
};

// A registry key. RegOpenKeyExW and RegCreateKeyExW both return ERROR_SUCCESS with
// a key, so an empty wrapper is a key that was never opened.
class unique_reg_key {
public:
    unique_reg_key() = default;
    explicit unique_reg_key(HKEY key) : key_(key) {}
    ~unique_reg_key() { reset(); }

    unique_reg_key(const unique_reg_key&) = delete;
    unique_reg_key& operator=(const unique_reg_key&) = delete;
    unique_reg_key(unique_reg_key&& other) noexcept : key_(other.release()) {}
    unique_reg_key& operator=(unique_reg_key&& other) noexcept {
        if (this != &other) reset(other.release());
        return *this;
    }

    HKEY get() const { return key_; }
    explicit operator bool() const { return key_ != nullptr; }

    HKEY release() {
        HKEY key = key_;
        key_ = nullptr;
        return key;
    }

    void reset(HKEY key = nullptr) {
        if (key_) RegCloseKey(key_);
        key_ = key;
    }

    HKEY* put() {
        reset();
        return &key_;
    }

private:
    HKEY key_ = nullptr;
};

// A service manager or service handle. OpenSCManagerW and OpenServiceW both return
// nullptr on failure.
class unique_sc_handle {
public:
    unique_sc_handle() = default;
    explicit unique_sc_handle(SC_HANDLE handle) : handle_(handle) {}
    ~unique_sc_handle() { reset(); }

    unique_sc_handle(const unique_sc_handle&) = delete;
    unique_sc_handle& operator=(const unique_sc_handle&) = delete;
    unique_sc_handle(unique_sc_handle&& other) noexcept : handle_(other.release()) {}
    unique_sc_handle& operator=(unique_sc_handle&& other) noexcept {
        if (this != &other) reset(other.release());
        return *this;
    }

    SC_HANDLE get() const { return handle_; }
    explicit operator bool() const { return handle_ != nullptr; }

    SC_HANDLE release() {
        SC_HANDLE handle = handle_;
        handle_ = nullptr;
        return handle;
    }

    void reset(SC_HANDLE handle = nullptr) {
        if (handle_) CloseServiceHandle(handle_);
        handle_ = handle;
    }

private:
    SC_HANDLE handle_ = nullptr;
};

} // namespace ug
