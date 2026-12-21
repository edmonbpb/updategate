cmake_minimum_required(VERSION 3.21)
project(UpdateGate LANGUAGES CXX RC)

if(NOT MSVC)
  message(FATAL_ERROR "UpdateGate is a Win32/MSVC project; configure with a Visual Studio toolchain.")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# /W4 /WX is the warning gate. No /wd suppressions: the tree compiles clean
# without them, so a new warning must be fixed rather than silenced.
add_compile_options(/W4 /WX /utf-8 /EHsc)
add_compile_definitions(UNICODE _UNICODE)

# Both images land in the build root: setup.rc embeds UpdateGate.exe, and rc.exe
# resolves that name through the include path below.
# Both images land in the build root, whatever the generator: setup.rc embeds
# UpdateGate.exe, and rc.exe resolves that name through the include path below.
# The $<0:> expression stops multi-config generators from appending a config
# subdirectory to the output path.
set(UG_OUTPUT_DIR "${CMAKE_BINARY_DIR}/$<0:>")

set(UG_APP_SOURCES
  proc.cpp
  elevation.cpp
  winupdate.cpp
  state.cpp
  log.cpp
  alert.cpp
  plan.cpp
  engine.cpp
  restore.cpp
  guard_service.cpp
  tray.cpp
  log_window.cpp
  ui.cpp
  cli.cpp
)

set(UG_SETUP_SOURCES
  installer.cpp
  setup_ui.cpp
)

add_executable(UpdateGate WIN32 ${UG_APP_SOURCES} resource.rc)
set_target_properties(UpdateGate PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${UG_OUTPUT_DIR}")
target_include_directories(UpdateGate PRIVATE ${CMAKE_SOURCE_DIR})
# resource.rc embeds app.manifest as RT_MANIFEST 1, so the linker must not
# generate a second one.
target_link_options(UpdateGate PRIVATE /MANIFEST:NO)
target_link_libraries(UpdateGate PRIVATE user32 advapi32 shell32 gdi32 gdiplus dwmapi comctl32)

add_executable(UpdateGateSetup WIN32 ${UG_SETUP_SOURCES} setup.rc)
set_target_properties(UpdateGateSetup PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${UG_OUTPUT_DIR}")
# setup.rc embeds the app image, so the app is built first; the build root is on
# the resource include path so rc.exe finds UpdateGate.exe there.
add_dependencies(UpdateGateSetup UpdateGate)
target_include_directories(UpdateGateSetup PRIVATE ${CMAKE_SOURCE_DIR} ${CMAKE_BINARY_DIR})
target_link_options(UpdateGateSetup PRIVATE /MANIFEST:NO)
target_link_libraries(UpdateGateSetup PRIVATE
  user32 advapi32 shell32 shlwapi ole32 gdiplus dwmapi uuid)
