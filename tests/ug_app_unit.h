// language: C++, file: ug_app_unit.h, target: Windows 10/11 x64, MSVC
// Includes the app's modules into one test translation unit, the way the
// single-file build used to. A harness that needs a different ACL stub defines
// ug_secure_data_dir (or the other ug_* predicates) before including this header,
// exactly as it did before the split.
//
// This is a test-only unity build: the shipped exe is built from the modules as
// separate translation units by CMakeLists.txt.
#pragma once

#include "../proc.cpp"
#include "../elevation.cpp"
#include "../winupdate.cpp"
#include "../state.cpp"
#include "../log.cpp"
#include "../alert.cpp"
#include "../plan.cpp"
#include "../engine.cpp"
#include "../restore.cpp"
#include "../guard_service.cpp"
#include "../tray.cpp"
#include "../log_window.cpp"
#include "../ui.cpp"
#include "../cli.cpp"
