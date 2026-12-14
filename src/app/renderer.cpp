#include "renderer.h"

#include <objbase.h>
#include <gdiplus.h>

#include <algorithm>
#include <cmath>
#include <vector>

#include "../common/csc_helper.h"

namespace synccrest {

namespace {

void BuildRoundedRectPath(Gdiplus::GraphicsPath &path, float x, float y, float w, float h,
                          float radius) {
    float r = (std::min)(radius, (std::min)(w, h) * 0.5f);
    if (r < 0.5f) {
        path.AddRectangle(Gdiplus::RectF(x, y, w, h));
        return;
    }
    float d = r * 2.0f;
    path.AddArc(x, y, d, d, 180.0f, 90.0f);
    path.AddArc(x + w - d, y, d, d, 270.0f, 90.0f);
    path.AddArc(x + w - d, y + h - d, d, d, 0.0f, 90.0f);
    path.AddArc(x, y + h - d, d, d, 90.0f, 90.0f);
    path.CloseFigure();
}

Gdiplus::Color ArgbToColor(uint32_t argb, BYTE overrideAlpha = 255) {
    BYTE r = static_cast<BYTE>((argb >> 16) & 0xFF);
    BYTE g = static_cast<BYTE>((argb >> 8) & 0xFF);
    BYTE b = static_cast<BYTE>(argb & 0xFF);
    return Gdiplus::Color(overrideAlpha, r, g, b);
}

void DrawPauseGlyph(Gdiplus::Graphics &g, float cx, float cy, float h,
                    const Gdiplus::Color &fgColor, const Gdiplus::Color &backingColor,
                    bool drawBacking) {
    float barW = (std::max)(1.6f, h * 0.28f);
    float gap = (std::max)(1.6f, h * 0.28f);
    float r = barW * 0.45f;
    float totalW = barW * 2.0f + gap;
    float x1 = cx - totalW * 0.5f;
    float x2 = x1 + barW + gap;
    float y = cy - h * 0.5f;

    if (drawBacking) {
        Gdiplus::SolidBrush backBrush(backingColor);
        float pad = (std::max)(0.8f, h * 0.14f);
        Gdiplus::GraphicsPath p1, p2;
        BuildRoundedRectPath(p1, x1 - pad, y - pad, barW + pad * 2.0f, h + pad * 2.0f, r + pad);
        BuildRoundedRectPath(p2, x2 - pad, y - pad, barW + pad * 2.0f, h + pad * 2.0f, r + pad);
        g.FillPath(&backBrush, &p1);
        g.FillPath(&backBrush, &p2);
    }

    Gdiplus::SolidBrush fgBrush(fgColor);
    Gdiplus::GraphicsPath b1, b2;
    BuildRoundedRectPath(b1, x1, y, barW, h, r);
    BuildRoundedRectPath(b2, x2, y, barW, h, r);
    g.FillPath(&fgBrush, &b1);
    g.FillPath(&fgBrush, &b2);
}

void DrawConflictBadge(Gdiplus::Graphics &g, float cx, float cy, float diameter,
                       bool outlineDark) {
    float r = diameter * 0.5f;
    if (outlineDark) {
        float pad = (std::max)(1.0f, diameter * 0.12f);
        Gdiplus::SolidBrush halo(Gdiplus::Color(200, 15, 23, 42));
        g.FillEllipse(&halo, cx - r - pad, cy - r - pad, (r + pad) * 2.0f, (r + pad) * 2.0f);
    }

    Gdiplus::SolidBrush badgeBrush(Gdiplus::Color(255, 245, 158, 11));  // Amber #F59E0B
    g.FillEllipse(&badgeBrush, cx - r, cy - r, diameter, diameter);

    Gdiplus::SolidBrush exclBrush(Gdiplus::Color(255, 17, 24, 39));
    float barW = (std::max)(1.5f, diameter * 0.17f);
    float barH = diameter * 0.38f;
    float barY = cy - diameter * 0.28f;
    Gdiplus::GraphicsPath barPath;
    BuildRoundedRectPath(barPath, cx - barW * 0.5f, barY, barW, barH, barW * 0.45f);
    g.FillPath(&exclBrush, &barPath);

    float dotD = (std::max)(1.6f, barW * 1.15f);
    float dotY = cy + diameter * 0.19f - dotD * 0.5f;
    g.FillEllipse(&exclBrush, cx - dotD * 0.5f, dotY, dotD, dotD);
}

}  // namespace

UINT GetWindowDpiSafe(HWND hwnd) {
    return GetDpiForWindowCompat(hwnd);
}

WidgetPixelSize ComputeWidgetPixelSize(const AppSettings &settings, UINT dpi,
                                       bool hasTransferTag) {
    const float kScale = (static_cast<float>(settings.scalePercent) / 100.0f) *
                         (static_cast<float>(dpi) / 96.0f);
    const float baseW = 136.0f;
    float baseH = settings.showLabel ? 108.0f : 82.0f;
    if (settings.showLabel && hasTransferTag) {
        baseH += 16.0f;
    }

    WidgetPixelSize sz;
    sz.width = (std::max)(48, static_cast<int>(std::lround(baseW * kScale)));
    sz.height = (std::max)(40, static_cast<int>(std::lround(baseH * kScale)));
    return sz;
}

uint32_t GetTargetColorForState(SyncVisualState state) {
    switch (state) {
        case SyncVisualState::Synced:
            return 0xFF2ECC71u;  // Emerald Green
        case SyncVisualState::CatchingUp:
        case SyncVisualState::OfflineWaiting:
            return 0xFFF1C40Fu;  // Warm Yellow
        case SyncVisualState::Uploading:
            return 0xFFE74C3Cu;  // Coral Red
        case SyncVisualState::Conflict:
            return 0xFFF59E0Bu;  // Amber Warning
        case SyncVisualState::Paused:
            return 0xFF94A3B8u;  // Cool Slate
        case SyncVisualState::NoShares:
        case SyncVisualState::CscDisabled:
        default:
            return 0xFF8E9AAFu;  // Neutral Slate
    }
}

uint32_t LerpArgb(uint32_t a, uint32_t b, float t) {
    t = ClampFloat(t, 0.0f, 1.0f);
    auto lerpByte = [a, b, t](int shift) -> uint32_t {
        float c0 = static_cast<float>((a >> shift) & 0xFF);
        float c1 = static_cast<float>((b >> shift) & 0xFF);
        int i0 = static_cast<int>(c0);
        int i1 = static_cast<int>(c1);
        int v = static_cast<int>(std::lround(c0 + (c1 - c0) * t));
        if (v == i0 && i0 != i1 && t > 0.0f) {
            v += (i1 > i0) ? 1 : -1;
        }
        return static_cast<uint32_t>((std::max)(0, (std::min)(255, v))) << shift;
    };
    return lerpByte(24) | lerpByte(16) | lerpByte(8) | lerpByte(0);
}

bool RenderWidgetToLayeredWindow(HWND hwnd, const AppSettings &settings,
                                 const RenderFrameState &frame, UINT dpi,
                                 const POINT *newPos) {
    if (!hwnd || !IsWindow(hwnd)) {
        return false;
    }

    const bool hasTag = !frame.transferTagText.empty();
    WidgetPixelSize px = ComputeWidgetPixelSize(settings, dpi, hasTag);
    const float kScale = (static_cast<float>(settings.scalePercent) / 100.0f) *
                         (static_cast<float>(dpi) / 96.0f);
    const int effBg = ResolveEffectiveBgStyle(settings.bgStyle);

    HDC screenDc = GetDC(nullptr);
    if (!screenDc) {
        return false;
    }

    HDC memDc = CreateCompatibleDC(screenDc);
    if (!memDc) {
        ReleaseDC(nullptr, screenDc);
        return false;
    }

    BITMAPINFO bmi{};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = px.width;
    bmi.bmiHeader.biHeight = -px.height;  // Top-down DIB
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    void *bits = nullptr;
    HBITMAP dib = CreateDIBSection(screenDc, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0);
    if (!dib || !bits) {
        DeleteDC(memDc);
        ReleaseDC(nullptr, screenDc);
        return false;
    }

    HGDIOBJ oldBmp = SelectObject(memDc, dib);

    {
        Gdiplus::Bitmap canvas(px.width, px.height, px.width * 4, PixelFormat32bppPARGB,
                               static_cast<BYTE *>(bits));
        Gdiplus::Graphics g(&canvas);
        g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
        g.SetPixelOffsetMode(Gdiplus::PixelOffsetModeHighQuality);
        g.SetTextRenderingHint(Gdiplus::TextRenderingHintAntiAliasGridFit);
        g.Clear(Gdiplus::Color(0, 0, 0, 0));

        const float margin = 2.0f * kScale;
        const float cardX = margin;
        const float cardY = margin;
        const float cardW = static_cast<float>(px.width) - margin * 2.0f;
        const float cardH = static_cast<float>(px.height) - margin * 2.0f;
        const float corner = static_cast<float>(settings.cornerRadius) * kScale;

        // 1. Background card (or 1/255 invisible hit-test target when BgStyle == None)
        Gdiplus::GraphicsPath cardPath;
        BuildRoundedRectPath(cardPath, cardX, cardY, cardW, cardH, corner);

        if (effBg == BG_NONE) {
            Gdiplus::SolidBrush hitBrush(Gdiplus::Color(1, 0, 0, 0));
            g.FillPath(&hitBrush, &cardPath);
        } else {
            BYTE alpha = static_cast<BYTE>(
                std::lround((static_cast<float>(settings.bgOpacity) / 100.0f) * 255.0f));
            if (alpha < 1) {
                alpha = 1;
            }

            if (effBg == BG_LIGHT) {
                Gdiplus::SolidBrush fillBrush(Gdiplus::Color(alpha, 248, 250, 252));
                g.FillPath(&fillBrush, &cardPath);

                BYTE borderAlpha = static_cast<BYTE>(
                    (std::min)(255, static_cast<int>(alpha * 0.25f) + 18));
                Gdiplus::Pen borderPen(Gdiplus::Color(borderAlpha, 15, 23, 42),
                                       (std::max)(1.0f, 1.0f * kScale));
                g.DrawPath(&borderPen, &cardPath);
            } else {
                Gdiplus::SolidBrush fillBrush(Gdiplus::Color(alpha, 18, 21, 28));
                g.FillPath(&fillBrush, &cardPath);

                BYTE borderAlpha = static_cast<BYTE>(
                    (std::min)(255, static_cast<int>(alpha * 0.28f) + 18));
                Gdiplus::Pen borderPen(Gdiplus::Color(borderAlpha, 255, 255, 255),
                                       (std::max)(1.0f, 1.0f * kScale));
                g.DrawPath(&borderPen, &cardPath);
            }
        }

        // 2. Arc Geometry (semi-circle from 180 deg [left] through 270 deg [top] to 360 deg [right])
        const float arcDiameter = 76.0f * kScale;
        const float arcThickness = static_cast<float>(settings.arcThickness) * kScale;
        const float arcCenterX = static_cast<float>(px.width) * 0.5f;
        const float arcTopY = settings.showLabel
                                  ? (18.0f * kScale)
                                  : ((static_cast<float>(px.height) - arcDiameter * 0.5f) * 0.5f +
                                     2.0f * kScale);
        const float arcLeft = arcCenterX - arcDiameter * 0.5f;
        const Gdiplus::RectF arcRect(arcLeft, arcTopY, arcDiameter, arcDiameter);

        // Background track arc
        Gdiplus::Color trackColor =
            (effBg == BG_LIGHT)
                ? Gdiplus::Color(46, 20, 25, 35)
                : Gdiplus::Color(58, 255, 255, 255);
        Gdiplus::Pen trackPen(trackColor, arcThickness);
        trackPen.SetStartCap(Gdiplus::LineCapRound);
        trackPen.SetEndCap(Gdiplus::LineCapRound);
        g.DrawArc(&trackPen, arcRect, 180.0f, 180.0f);

        // Active status arc drawn as a single continuous rounded-cap arc
        float leftF = ClampFloat(frame.leftFill, 0.0f, 1.0f);
        float rightF = ClampFloat(frame.rightFill, 0.0f, 1.0f);
        float totalSweep = 90.0f * (leftF + rightF);
        float startAngle = 270.0f - 90.0f * leftF;

        if (totalSweep > 1.0f) {
            Gdiplus::Pen glowPen(ArgbToColor(frame.arcColorArgb, 54), arcThickness * 1.45f);
            glowPen.SetStartCap(Gdiplus::LineCapRound);
            glowPen.SetEndCap(Gdiplus::LineCapRound);
            g.DrawArc(&glowPen, arcRect, startAngle, totalSweep);

            Gdiplus::Pen activePen(ArgbToColor(frame.arcColorArgb, 255), arcThickness);
            activePen.SetStartCap(Gdiplus::LineCapRound);
            activePen.SetEndCap(Gdiplus::LineCapRound);
            g.DrawArc(&activePen, arcRect, startAngle, totalSweep);
        }

        // 2b. Optional inner cues inside arch for Pause & Sync Conflict states
        const float innerY = arcTopY + arcDiameter * 0.36f;
        Gdiplus::Color cueFg =
            (effBg == BG_LIGHT) ? Gdiplus::Color(235, 30, 41, 59) : Gdiplus::Color(240, 241, 245, 249);
        Gdiplus::Color cueBack =
            (effBg == BG_LIGHT) ? Gdiplus::Color(150, 255, 255, 255) : Gdiplus::Color(150, 15, 23, 42);
        if (frame.isPaused && frame.hasConflicts) {
            DrawPauseGlyph(g, arcCenterX - 8.5f * kScale, innerY, 13.0f * kScale, cueFg, cueBack,
                           effBg == BG_NONE);
            DrawConflictBadge(g, arcCenterX + 8.5f * kScale, innerY, 14.5f * kScale, true);
        } else if (frame.isPaused) {
            DrawPauseGlyph(g, arcCenterX, innerY, 14.0f * kScale, cueFg, cueBack,
                           effBg == BG_NONE);
        } else if (frame.hasConflicts) {
            DrawConflictBadge(g, arcCenterX, innerY, 16.0f * kScale, true);
        }

        // 3. Descriptive status text beneath the arc (plus optional desktop transfer speed/ETA tag)
        if (settings.showLabel && !frame.statusText.empty()) {
            const float labelTop = arcTopY + arcDiameter * 0.5f + arcThickness * 0.5f + 7.0f * kScale;
            const float labelPad = 8.0f * kScale;
            const float labelW = static_cast<float>(px.width) - labelPad * 2.0f;
            const float availH = static_cast<float>(px.height) - labelTop - 6.0f * kScale;
            const float labelH = hasTag ? (std::min)(availH, 20.0f * kScale) : availH;

            if (labelW > 10.0f && labelH > 8.0f) {
                bool useBlackText = false;
                if (settings.textColorMode == TEXT_BLACK) {
                    useBlackText = true;
                } else if (settings.textColorMode == TEXT_WHITE) {
                    useBlackText = false;
                } else {
                    useBlackText = (effBg == BG_LIGHT);
                }

                Gdiplus::FontFamily family(L"Segoe UI");
                Gdiplus::Font labelFont(&family,
                                        (std::max)(8.5f, 12.0f * kScale),
                                        Gdiplus::FontStyleBold, Gdiplus::UnitPixel);

                Gdiplus::StringFormat fmt;
                fmt.SetAlignment(Gdiplus::StringAlignmentCenter);
                fmt.SetLineAlignment(Gdiplus::StringAlignmentCenter);
                fmt.SetTrimming(Gdiplus::StringTrimmingEllipsisCharacter);
                fmt.SetFormatFlags(Gdiplus::StringFormatFlagsNoWrap);

                Gdiplus::RectF textRect(labelPad, labelTop, labelW, labelH);

                if (settings.textShadow && !useBlackText) {
                    Gdiplus::RectF shadowRect = textRect;
                    shadowRect.X += 1.0f * kScale;
                    shadowRect.Y += 1.0f * kScale;
                    Gdiplus::SolidBrush shadowBrush(Gdiplus::Color(150, 0, 0, 0));
                    g.DrawString(frame.statusText.c_str(), -1, &labelFont, shadowRect, &fmt,
                                 &shadowBrush);
                } else if (settings.textShadow && useBlackText) {
                    Gdiplus::RectF shadowRect = textRect;
                    shadowRect.X += 0.8f * kScale;
                    shadowRect.Y += 0.8f * kScale;
                    Gdiplus::SolidBrush shadowBrush(Gdiplus::Color(90, 255, 255, 255));
                    g.DrawString(frame.statusText.c_str(), -1, &labelFont, shadowRect, &fmt,
                                 &shadowBrush);
                }

                Gdiplus::SolidBrush textBrush(
                    useBlackText ? Gdiplus::Color(245, 20, 24, 31)
                                 : Gdiplus::Color(248, 248, 250, 252));
                g.DrawString(frame.statusText.c_str(), -1, &labelFont, textRect, &fmt, &textBrush);

                if (hasTag) {
                    const float tagTop = labelTop + labelH + 1.0f * kScale;
                    const float tagH = (std::max)(10.0f * kScale,
                                                  static_cast<float>(px.height) - tagTop - 5.0f * kScale);
                    Gdiplus::RectF tagRect(labelPad, tagTop, labelW, tagH);
                    Gdiplus::Font tagFont(&family,
                                          (std::max)(8.0f, 10.2f * kScale),
                                          Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);
                    if (settings.textShadow && !useBlackText) {
                        Gdiplus::RectF tsRect = tagRect;
                        tsRect.X += 0.8f * kScale;
                        tsRect.Y += 0.8f * kScale;
                        Gdiplus::SolidBrush tsBrush(Gdiplus::Color(130, 0, 0, 0));
                        g.DrawString(frame.transferTagText.c_str(), -1, &tagFont, tsRect, &fmt,
                                     &tsBrush);
                    }
                    Gdiplus::SolidBrush tagBrush(
                        useBlackText ? Gdiplus::Color(225, 51, 65, 85)
                                     : Gdiplus::Color(235, 195, 208, 224));
                    g.DrawString(frame.transferTagText.c_str(), -1, &tagFont, tagRect, &fmt,
                                 &tagBrush);
                }
            }
        }
    }

    POINT ptSrc{0, 0};
    SIZE wndSize{px.width, px.height};
    POINT dstPos{};
    POINT *pDstPos = nullptr;
    if (newPos) {
        dstPos = *newPos;
        pDstPos = &dstPos;
    }

    BLENDFUNCTION blend{};
    blend.BlendOp = AC_SRC_OVER;
    blend.BlendFlags = 0;
    blend.SourceConstantAlpha = 255;
    blend.AlphaFormat = AC_SRC_ALPHA;

    BOOL ok = UpdateLayeredWindow(hwnd, screenDc, pDstPos, &wndSize, memDc, &ptSrc, 0, &blend,
                                  ULW_ALPHA);

    SelectObject(memDc, oldBmp);
    DeleteObject(dib);
    DeleteDC(memDc);
    ReleaseDC(nullptr, screenDc);

    return ok != FALSE;
}

HICON RenderTrayIcon(const RenderFrameState &frame, UINT dpi, bool isLightTaskbar) {
    int iconPx = MulDiv(16, static_cast<int>(dpi), 96);
    iconPx = (std::max)(16, (std::min)(64, iconPx));
    const int ssPx = iconPx * 4;

    Gdiplus::Bitmap hiBmp(ssPx, ssPx, PixelFormat32bppPARGB);
    {
        Gdiplus::Graphics g(&hiBmp);
        g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
        g.SetPixelOffsetMode(Gdiplus::PixelOffsetModeHighQuality);
        g.Clear(Gdiplus::Color(0, 0, 0, 0));

        float fSize = static_cast<float>(ssPx);
        float arcDiameter = fSize * 0.78f;
        float arcThickness = (std::max)(6.0f, fSize * 0.165f);
        float arcLeft = (fSize - arcDiameter) * 0.5f;
        float arcTop = fSize * 0.24f;
        Gdiplus::RectF arcRect(arcLeft, arcTop, arcDiameter, arcDiameter);

        // Simplified track arc matching system taskbar theme
        Gdiplus::Color trackCol = isLightTaskbar
                                      ? Gdiplus::Color(110, 30, 41, 59)
                                      : Gdiplus::Color(92, 255, 255, 255);
        Gdiplus::Pen trackPen(trackCol, arcThickness);
        trackPen.SetStartCap(Gdiplus::LineCapRound);
        trackPen.SetEndCap(Gdiplus::LineCapRound);
        g.DrawArc(&trackPen, arcRect, 180.0f, 180.0f);

        float leftF = ClampFloat(frame.leftFill, 0.0f, 1.0f);
        float rightF = ClampFloat(frame.rightFill, 0.0f, 1.0f);
        float totalSweep = 90.0f * (leftF + rightF);
        float startAngle = 270.0f - 90.0f * leftF;
        if (totalSweep > 1.0f) {
            Gdiplus::Pen activePen(ArgbToColor(frame.arcColorArgb, 255), arcThickness);
            activePen.SetStartCap(Gdiplus::LineCapRound);
            activePen.SetEndCap(Gdiplus::LineCapRound);
            g.DrawArc(&activePen, arcRect, startAngle, totalSweep);
        }

        // Minimal inner cues on the tray icon for Paused / Conflicts
        float centerY = fSize * 0.66f;
        Gdiplus::Color cueFg =
            isLightTaskbar ? Gdiplus::Color(255, 15, 23, 42) : Gdiplus::Color(255, 248, 250, 252);
        Gdiplus::Color cueBack =
            isLightTaskbar ? Gdiplus::Color(190, 255, 255, 255) : Gdiplus::Color(190, 15, 23, 42);
        if (frame.isPaused && frame.hasConflicts) {
            DrawPauseGlyph(g, fSize * 0.37f, centerY, fSize * 0.28f, cueFg, cueBack, true);
            DrawConflictBadge(g, fSize * 0.64f, centerY, fSize * 0.34f, true);
        } else if (frame.isPaused) {
            DrawPauseGlyph(g, fSize * 0.50f, centerY, fSize * 0.28f, cueFg, cueBack, true);
        } else if (frame.hasConflicts) {
            DrawConflictBadge(g, fSize * 0.50f, centerY, fSize * 0.36f, true);
        }
    }

    HDC screenDc = GetDC(nullptr);
    if (!screenDc) {
        return nullptr;
    }
    BITMAPINFO bmi{};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = iconPx;
    bmi.bmiHeader.biHeight = -iconPx;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    void *bits = nullptr;
    HBITMAP hColor = CreateDIBSection(screenDc, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0);
    ReleaseDC(nullptr, screenDc);
    if (!hColor || !bits) {
        if (hColor) DeleteObject(hColor);
        return nullptr;
    }

    {
        Gdiplus::Bitmap outBmp(iconPx, iconPx, iconPx * 4, PixelFormat32bppPARGB,
                               static_cast<BYTE *>(bits));
        Gdiplus::Graphics og(&outBmp);
        og.SetInterpolationMode(Gdiplus::InterpolationModeHighQualityBicubic);
        og.Clear(Gdiplus::Color(0, 0, 0, 0));
        og.DrawImage(&hiBmp, 0, 0, iconPx, iconPx);
    }

    int maskStride = ((iconPx + 15) / 16) * 2;
    std::vector<BYTE> zeroMask(static_cast<size_t>(maskStride) * static_cast<size_t>(iconPx), 0);
    HBITMAP hMask = CreateBitmap(iconPx, iconPx, 1, 1, zeroMask.data());

    HICON hIcon = nullptr;
    if (hMask) {
        ICONINFO ii{};
        ii.fIcon = TRUE;
        ii.hbmMask = hMask;
        ii.hbmColor = hColor;
        hIcon = CreateIconIndirect(&ii);
        DeleteObject(hMask);
    }
    DeleteObject(hColor);
    return hIcon;
}

}  // namespace synccrest
