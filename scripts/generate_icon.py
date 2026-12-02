#!/usr/bin/env python3
"""Generate Logo 2 (Tri-State Sync Crest) PNG and multi-resolution Windows ICO."""

import math
import os
from PIL import Image, ImageDraw


def draw_annular_segment(
    draw: ImageDraw.ImageDraw,
    cx: float,
    cy: float,
    r_mid: float,
    thickness: float,
    start_deg: float,
    end_deg: float,
    color: tuple[int, int, int, int],
    cap_start: bool = False,
    cap_end: bool = False,
    steps: int = 140,
) -> None:
    """Draw a smooth radial-cut arc segment with optional rounded circular end caps."""
    half_t = thickness * 0.5
    r_out = r_mid + half_t
    r_in = r_mid - half_t

    outer_pts = []
    inner_pts = []
    for i in range(steps + 1):
        ang = math.radians(start_deg + (end_deg - start_deg) * (i / steps))
        ca, sa = math.cos(ang), math.sin(ang)
        outer_pts.append((cx + r_out * ca, cy + r_out * sa))
        inner_pts.append((cx + r_in * ca, cy + r_in * sa))

    draw.polygon(outer_pts + list(reversed(inner_pts)), fill=color)

    if cap_start:
        ang = math.radians(start_deg)
        mx = cx + r_mid * math.cos(ang)
        my = cy + r_mid * math.sin(ang)
        draw.ellipse((mx - half_t, my - half_t, mx + half_t, my + half_t), fill=color)

    if cap_end:
        ang = math.radians(end_deg)
        mx = cx + r_mid * math.cos(ang)
        my = cy + r_mid * math.sin(ang)
        draw.ellipse((mx - half_t, my - half_t, mx + half_t, my + half_t), fill=color)


def draw_round_arc_stroke(
    draw: ImageDraw.ImageDraw,
    cx: float,
    cy: float,
    radius: float,
    thickness: float,
    start_deg: float,
    end_deg: float,
    color: tuple[int, int, int, int],
    steps: int = 120,
) -> None:
    """Draw an anti-aliased rounded-cap stroke arc."""
    half_t = thickness * 0.5
    for i in range(steps + 1):
        ang = math.radians(start_deg + (end_deg - start_deg) * (i / steps))
        x = cx + radius * math.cos(ang)
        y = cy + radius * math.sin(ang)
        draw.ellipse((x - half_t, y - half_t, x + half_t, y + half_t), fill=color)


def draw_sync_arrows(
    draw: ImageDraw.ImageDraw,
    cx: float,
    cy: float,
    size: float,
    color: tuple[int, int, int, int],
) -> None:
    """Draw a crisp two-arrow circular sync glyph inside the crest arch."""
    r = size * 0.098
    stroke = size * 0.028

    # Top curved arrow (left-up to right-upper)
    draw_round_arc_stroke(draw, cx, cy, r, stroke, 200.0, 332.0, color, steps=90)
    tip_t = (cx + (r * 0.99) * math.cos(math.radians(349.0)), cy + (r * 0.99) * math.sin(math.radians(349.0)))
    b1_t = (cx + (r + stroke * 1.35) * math.cos(math.radians(322.0)), cy + (r + stroke * 1.35) * math.sin(math.radians(322.0)))
    b2_t = (cx + (r - stroke * 1.35) * math.cos(math.radians(322.0)), cy + (r - stroke * 1.35) * math.sin(math.radians(322.0)))
    draw.polygon([tip_t, b1_t, b2_t], fill=color)

    # Bottom curved arrow (right-down to left-lower)
    draw_round_arc_stroke(draw, cx, cy, r, stroke, 20.0, 152.0, color, steps=90)
    tip_b = (cx + (r * 0.99) * math.cos(math.radians(169.0)), cy + (r * 0.99) * math.sin(math.radians(169.0)))
    b1_b = (cx + (r + stroke * 1.35) * math.cos(math.radians(142.0)), cy + (r + stroke * 1.35) * math.sin(math.radians(142.0)))
    b2_b = (cx + (r - stroke * 1.35) * math.cos(math.radians(142.0)), cy + (r - stroke * 1.35) * math.sin(math.radians(142.0)))
    draw.polygon([tip_b, b1_b, b2_b], fill=color)


def render_icon(size: int = 1024) -> Image.Image:
    ss = size * 2
    img = Image.new("RGBA", (ss, ss), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    # Clean dark obsidian squircle tile with crisp metallic rim and transparent exterior
    pad = int(ss * 0.045)
    corner = int(ss * 0.22)
    badge_rect = (pad, pad, ss - pad, ss - pad)

    draw.rounded_rectangle(badge_rect, radius=corner, fill=(17, 22, 31, 255))
    draw.rounded_rectangle(
        badge_rect,
        radius=corner,
        outline=(48, 60, 82, 255),
        width=max(2, int(ss * 0.015)),
    )

    # Centered upward tri-state crest arc (~218 deg sweep: 161 -> 379 deg)
    cx = ss * 0.50
    cy = ss * 0.56
    radius = ss * 0.285
    thickness = ss * 0.106

    amber = (241, 196, 15, 255)   # Catching up (left)
    emerald = (34, 197, 94, 255)  # Synced crest (top)
    coral = (231, 76, 60, 255)    # Pending upload (right)

    draw_annular_segment(draw, cx, cy, radius, thickness, 161.0, 226.5, amber, cap_start=True, cap_end=False)
    draw_annular_segment(draw, cx, cy, radius, thickness, 232.0, 308.0, emerald, cap_start=False, cap_end=False)
    draw_annular_segment(draw, cx, cy, radius, thickness, 313.5, 379.0, coral, cap_start=False, cap_end=True)

    draw_sync_arrows(draw, cx, cy - ss * 0.005, ss, (248, 250, 252, 255))

    return img.resize((size, size), Image.Resampling.LANCZOS)


def main() -> None:
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    out_dir = os.path.join(repo_root, "assets")
    os.makedirs(out_dir, exist_ok=True)

    master = render_icon(1024)

    logo_png = os.path.join(out_dir, "logo.png")
    master.resize((512, 512), Image.Resampling.LANCZOS).save(logo_png, format="PNG")
    print(f"Generated {logo_png} ({os.path.getsize(logo_png)} bytes)")

    ico_path = os.path.join(out_dir, "app.ico")
    sizes = [256, 128, 64, 48, 32, 24, 16]
    icons = [master.resize((s, s), Image.Resampling.LANCZOS) for s in sizes]
    icons[0].save(
        ico_path,
        format="ICO",
        sizes=[(s, s) for s in sizes],
        append_images=icons[1:],
    )
    print(f"Generated {ico_path} ({os.path.getsize(ico_path)} bytes) with sizes {sizes}")


if __name__ == "__main__":
    main()
