#pragma once

#include <windows.h>

namespace synccrest::server {

// Runs the SyncCrest Server static tray icon + configuration GUI message loop.
int RunServerGuiApp(HINSTANCE hInstance);

}  // namespace synccrest::server
