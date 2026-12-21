// language: C++, file: ug_setup_unit.h, target: Windows 10/11 x64, MSVC
// Includes the installer's modules into one test translation unit, the way the
// single-file build used to. Test-only: the shipped installer is built from the
// modules as separate translation units by CMakeLists.txt.
#pragma once

#include "../installer.cpp"
#include "../setup_ui.cpp"
