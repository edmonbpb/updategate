// Single source of truth for the UpdateGate version.
// Included by the C++ sources and by the resource compiler.
#ifndef UPDATEGATE_VERSION_H
#define UPDATEGATE_VERSION_H

#define APP_VER_MAJOR 1
#define APP_VER_MINOR 3
#define APP_VER_PATCH 2

#define APP_VER_STR_(x) #x
#define APP_VER_STR(x) APP_VER_STR_(x)
#define APP_VER_STRING APP_VER_STR(APP_VER_MAJOR) "." APP_VER_STR(APP_VER_MINOR) "." APP_VER_STR(APP_VER_PATCH)

#endif
