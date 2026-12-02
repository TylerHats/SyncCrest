#pragma once

#include <windows.h>
#include <cstdint>
#include <string>

#include "settings.h"
#include "sync_logic.h"

namespace synccrest {

struct WidgetPixelSize {
    int width = 136;
    int height = 108;
};

struct RenderFrameState {
    float leftFill = 1.0f;
    float rightFill = 1.0f;
    uint32_t arcColorArgb = 0xFF2ECC71u;  // ARGB
    bool isPaused = false;
    bool hasConflicts = false;
    int conflictCount = 0;
    std::wstring statusText = L"Synced";
    std::wstring transferTagText;
};

UINT GetWindowDpiSafe(HWND hwnd);
WidgetPixelSize ComputeWidgetPixelSize(const AppSettings &settings, UINT dpi,
                                       bool hasTransferTag = false);
uint32_t GetTargetColorForState(SyncVisualState state);
uint32_t LerpArgb(uint32_t a, uint32_t b, float t);

bool RenderWidgetToLayeredWindow(HWND hwnd, const AppSettings &settings,
                                 const RenderFrameState &frame, UINT dpi,
                                 const POINT *newPos = nullptr);

HICON RenderTrayIcon(const RenderFrameState &frame, UINT dpi, bool isLightTaskbar);

}  // namespace synccrest
