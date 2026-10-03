"""Munchkin's eyes and paws on the desktop: screen capture, input control, pointer overlay.

Cross-platform via mss (capture), Pillow (scaling/encoding), pyautogui (input) and tkinter
(overlay). All imports are lazy so the rest of Munchkin works without them.

Coordinate spaces:
  model   - pixels of the (possibly downscaled) screenshot Claude sees
  image   - pixels of the raw capture (physical pixels; 2x on Retina)
  screen  - the OS input coordinate space pyautogui uses (logical points)
"""

from __future__ import annotations

import base64
import hashlib
import io
import math
import queue
import threading
import time
from dataclasses import dataclass
from typing import Callable

SCREEN_MEMBERS = {"screenshot", "zoom", "cursor_position", "wait"}
CONTROL_MEMBERS = {
    "left_click", "right_click", "middle_click", "double_click", "triple_click", "left_click_drag",
    "mouse_move", "left_mouse_down", "left_mouse_up", "scroll", "type", "key", "hold_key",
}

# Toolset key names -> pyautogui key names.
KEY_MAP = {
    "return": "enter", "enter": "enter", "escape": "esc", "esc": "esc", "backspace": "backspace",
    "delete": "delete", "tab": "tab", "space": "space", "page_up": "pageup", "pageup": "pageup",
    "page_down": "pagedown", "pagedown": "pagedown", "home": "home", "end": "end", "up": "up",
    "down": "down", "left": "left", "right": "right", "ctrl": "ctrl", "control": "ctrl",
    "shift": "shift", "alt": "alt", "option": "alt", "cmd": "command", "command": "command",
    "super": "SUPER", "win": "win", "meta": "SUPER", "capslock": "capslock", "insert": "insert",
}
MAX_LONG_EDGE = 1600  # well inside the model limit (2576) and cheaper per screenshot


def scale_for(width: int, height: int, cap: int = MAX_LONG_EDGE) -> float:
    """Downscale factor so the image fits the model's limits (long edge and visual tokens)."""
    long_edge = max(width, height)
    long_edge_scale = min(2576, cap) / long_edge
    pixel_scale = math.sqrt(4784 * 28 * 28 / (width * height))
    return min(1.0, long_edge_scale, pixel_scale)


@dataclass
class Shot:
    image: "object"           # PIL.Image in model space
    jpeg: bytes
    sha256: str
    scale: float              # model = image * scale
    image_size: tuple[int, int]
    monitor: dict             # {"left","top","width","height"} in screen space
    ts: float

    @property
    def model_size(self) -> tuple[int, int]:
        return self.image.size

    def to_screen(self, x: float, y: float) -> tuple[int, int]:
        iw, ih = self.image_size
        px, py = x / self.scale, y / self.scale                      # model -> image
        sx = self.monitor["left"] + px * self.monitor["width"] / iw  # image -> screen (Retina-aware)
        sy = self.monitor["top"] + py * self.monitor["height"] / ih
        return round(sx), round(sy)

    def to_model(self, sx: float, sy: float) -> tuple[int, int]:
        iw, ih = self.image_size
        px = (sx - self.monitor["left"]) * iw / self.monitor["width"]
        py = (sy - self.monitor["top"]) * ih / self.monitor["height"]
        return round(px * self.scale), round(py * self.scale)

    def data_url(self) -> str:
        return "data:image/jpeg;base64," + base64.b64encode(self.jpeg).decode()


def _fit(img, size: tuple[int, int]):
    """Scale img to fit inside size, keeping aspect ratio (zoom upscales small regions)."""
    r = min(size[0] / img.width, size[1] / img.height)
    return img.resize((max(1, round(img.width * r)), max(1, round(img.height * r))))


def _encode(img, quality: int = 80) -> bytes:
    buf = io.BytesIO()
    img.convert("RGB").save(buf, "JPEG", quality=quality, optimize=True)
    return buf.getvalue()


class Screen:
    """Captures the primary monitor. `grabber` can be swapped for tests/headless use."""

    def __init__(self, grabber: Callable[[], tuple[object, dict]] | None = None, monitor_index: int = 1):
        self._grabber = grabber or self._mss_grab
        self.monitor_index = monitor_index
        self.last: Shot | None = None
        self._lock = threading.Lock()

    def _mss_grab(self):
        import mss
        from PIL import Image

        factory = getattr(mss, "MSS", None) or mss.mss  # mss >= 10 renamed the class
        with factory() as sct:
            mon = sct.monitors[self.monitor_index]
            raw = sct.grab(mon)
            img = Image.frombytes("RGB", raw.size, raw.bgra, "raw", "BGRX")
        return img, {"left": mon["left"], "top": mon["top"], "width": mon["width"], "height": mon["height"]}

    def capture(self) -> Shot:
        img, mon = self._grabber()
        s = scale_for(*img.size)
        model = img if s >= 1.0 else img.resize((max(1, round(img.width * s)), max(1, round(img.height * s))))
        jpeg = _encode(model)
        shot = Shot(model, jpeg, hashlib.sha256(jpeg).hexdigest(), s, img.size, mon, time.time())
        with self._lock:
            self.last = shot
        return shot

    def zoom(self, region: list[int]) -> Shot:
        """Crop a model-space region from a fresh capture, scaled up to the model image size."""
        img, mon = self._grabber()
        s = scale_for(*img.size)
        target = (max(1, round(img.width * s)), max(1, round(img.height * s)))
        x0, y0, x1, y1 = [v / s for v in region]
        x0, x1 = sorted((max(0, x0), min(img.width, x1)))
        y0, y1 = sorted((max(0, y0), min(img.height, y1)))
        if x1 - x0 < 2 or y1 - y0 < 2:
            raise ValueError("zoom region is empty")
        crop = img.crop((round(x0), round(y0), round(x1), round(y1)))
        crop = _fit(crop, target)
        jpeg = _encode(crop, 85)
        return Shot(crop, jpeg, hashlib.sha256(jpeg).hexdigest(), s, img.size, mon, time.time())

    @staticmethod
    def changed(a: Shot | None, b: Shot, threshold: float = 6.0) -> bool:
        """Cheap perceptual diff: mean abs difference of 64x36 greyscale thumbnails."""
        if a is None:
            return True
        ta = a.image.convert("L").resize((64, 36))
        tb = b.image.convert("L").resize((64, 36))
        diff = sum(abs(p - q) for p, q in zip(ta.tobytes(), tb.tobytes())) / (64 * 36)
        return diff > threshold


def marked_preview(shot: Shot, points: list[tuple[int, int]], box: int = 360) -> str:
    """Crop around the target(s) and draw a crosshair, for the phone approval card."""
    from PIL import ImageDraw

    img = shot.image.convert("RGB")
    if points:
        cx = sum(p[0] for p in points) / len(points)
        cy = sum(p[1] for p in points) / len(points)
        half = box // 2
        left = int(min(max(0, cx - half), max(0, img.width - box)))
        top = int(min(max(0, cy - half), max(0, img.height - box)))
        img = img.crop((left, top, min(img.width, left + box), min(img.height, top + box))).copy()
        draw = ImageDraw.Draw(img)
        for (x, y) in points:
            x, y = x - left, y - top
            for r, w in ((18, 4), (6, 0)):
                draw.ellipse((x - r, y - r, x + r, y + r), outline=(255, 64, 160), width=w or 1, fill=None if w else (255, 64, 160))
            draw.line((x - 28, y, x - 20, y), fill=(255, 64, 160), width=3)
            draw.line((x + 20, y, x + 28, y), fill=(255, 64, 160), width=3)
            draw.line((x, y - 28, x, y - 20), fill=(255, 64, 160), width=3)
            draw.line((x, y + 20, x, y + 28), fill=(255, 64, 160), width=3)
    else:
        img.thumbnail((640, 640))
    return "data:image/jpeg;base64," + base64.b64encode(_encode(img, 80)).decode()


# -- overlay ------------------------------------------------------------------------------

class NullOverlay:
    available = False

    def point(self, x: int, y: int, label: str = "") -> None:
        pass

    def run(self, stop: threading.Event) -> None:
        stop.wait()


class TkOverlay:
    """A small always-on-top paw bubble that appears where Munchkin points.

    tkinter must own the main thread (macOS requires it), so the companion runs the
    server and agent in background threads and calls `run()` from the main thread.
    """

    available = True

    def __init__(self):
        self._q: queue.Queue = queue.Queue()

    def point(self, x: int, y: int, label: str = "") -> None:
        self._q.put((x, y, label))

    def run(self, stop: threading.Event) -> None:
        import tkinter as tk

        root = tk.Tk()
        root.withdraw()
        bubbles: list = []

        def show(x, y, label):
            win = tk.Toplevel(root)
            win.overrideredirect(True)
            win.attributes("-topmost", True)
            try:
                win.attributes("-alpha", 0.94)
            except tk.TclError:
                pass
            frame = tk.Frame(win, bg="#ff4fa3", padx=2, pady=2)
            frame.pack()
            inner = tk.Frame(frame, bg="#1a1530", padx=10, pady=6)
            inner.pack()
            tk.Label(inner, text="◤ \U0001f43e", fg="#ff7cc0", bg="#1a1530", font=("Helvetica", 16, "bold")).pack(side="left")
            if label:
                tk.Label(inner, text=label[:60], fg="white", bg="#1a1530", font=("Helvetica", 12)).pack(side="left", padx=(6, 0))
            win.update_idletasks()
            # Arrow corner (top-left) sits on the target.
            win.geometry(f"+{max(0, x)}+{max(0, y)}")
            bubbles.append(win)
            root.after(5000, lambda: (win.destroy(), bubbles.remove(win) if win in bubbles else None))

        def pump():
            if stop.is_set():
                root.quit()
                return
            try:
                while True:
                    show(*self._q.get_nowait())
            except queue.Empty:
                pass
            root.after(80, pump)

        root.after(80, pump)
        root.mainloop()
        try:
            root.destroy()
        except tk.TclError:
            pass


def make_overlay(enabled: bool = True):
    if not enabled:
        return NullOverlay()
    try:
        import tkinter as tk

        r = tk.Tk()
        r.destroy()
        return TkOverlay()
    except Exception:
        return NullOverlay()


# -- the computer toolset -----------------------------------------------------------------

class Desktop:
    """Implements munchkin.agent.ComputerHandler for the computer_toolset_20260801 members."""

    def __init__(self, screen: Screen, overlay=None, input_backend=None, on_shot: Callable[[Shot], None] | None = None):
        self.screen = screen
        self.overlay = overlay or NullOverlay()
        self._input = input_backend
        self.on_shot = on_shot

    # ComputerHandler -------------------------------------------------------------
    def api_tool(self) -> dict:
        return {"type": "computer_toolset_20260801"}

    def tier_for(self, member: str) -> str:
        if member in SCREEN_MEMBERS:
            return "screen"
        if member in CONTROL_MEMBERS:
            return "control"
        return "deny-unknown-member"

    def describe(self, member: str, args: dict) -> str:
        coord = args.get("coordinate")
        where = f" at {coord}" if coord else ""
        if member == "type":
            t = str(args.get("text", ""))
            return f'type "{t[:80]}{"..." if len(t) > 80 else ""}"'
        if member in ("key", "hold_key"):
            rep = f" x{args['repeat']}" if args.get("repeat", 1) != 1 else ""
            return f"press {args.get('text')}{rep}"
        if member == "scroll":
            return f"scroll {args.get('scroll_direction')} {args.get('scroll_amount')}{where}"
        if member == "left_click_drag":
            return f"drag {args.get('start_coordinate')} -> {coord}"
        if member == "zoom":
            return f"zoom into {args.get('region')}"
        mods = f" holding {args['text']}" if args.get("text") and "click" in member else ""
        return f"{member.replace('_', ' ')}{where}{mods}"

    def preview(self, member: str, args: dict) -> dict | None:
        shot = self.screen.last
        pts = [tuple(p) for p in (args.get("start_coordinate"), args.get("coordinate")) if p]
        if shot is None:
            return {"member": member}
        return {"member": member, "image": marked_preview(shot, pts), "points": pts, "model_size": shot.model_size}

    def run(self, member: str, args: dict):
        if member == "screenshot":
            shot = self.screen.capture()
            if self.on_shot:
                self.on_shot(shot)
            return [self._image(shot)], shot.sha256
        if member == "zoom":
            region = args.get("region") or []
            if len(region) != 4:
                raise ValueError("zoom needs region [x0, y0, x1, y1]")
            shot = self.screen.zoom(region)
            return [self._image(shot)], shot.sha256
        if member == "wait":
            time.sleep(min(float(args.get("duration", 1)), 30))
            return [{"type": "text", "text": "OK"}], None
        shot = self.screen.last or self.screen.capture()
        if member == "cursor_position":
            x, y = self._gui().position()
            mx, my = shot.to_model(x, y)
            return [{"type": "text", "text": f"[{mx}, {my}]"}], None
        self._control(member, args, shot)
        return [{"type": "text", "text": "OK"}], None

    # helpers --------------------------------------------------------------------------
    @staticmethod
    def _image(shot: Shot) -> dict:
        return {"type": "image", "source": {"type": "base64", "media_type": "image/jpeg", "data": base64.b64encode(shot.jpeg).decode()}}

    def _gui(self):
        if self._input is None:
            import pyautogui

            pyautogui.FAILSAFE = True  # slam the mouse into a corner to abort
            pyautogui.PAUSE = 0.05
            self._input = pyautogui
        return self._input

    @staticmethod
    def _keys(text: str) -> list[str]:
        import sys

        out = []
        for part in str(text).replace(" ", "").split("+"):
            k = KEY_MAP.get(part.lower(), part.lower() if len(part) > 1 else part)
            if k == "SUPER":
                k = "command" if sys.platform == "darwin" else "win"
            out.append(k)
        return [k for k in out if k]

    def _xy(self, shot: Shot, coord) -> tuple[int, int]:
        if not coord or len(coord) != 2:
            raise ValueError("coordinate must be [x, y]")
        w, h = shot.model_size
        x, y = coord
        if not (0 <= x <= w and 0 <= y <= h):
            raise ValueError(f"coordinate {coord} is outside the {w}x{h} screenshot")
        return shot.to_screen(x, y)

    def _control(self, member: str, args: dict, shot: Shot) -> None:
        g = self._gui()
        coord = args.get("coordinate")
        mods = self._keys(args["text"]) if args.get("text") and member not in ("type", "key", "hold_key") else []
        for m in mods:
            g.keyDown(m)
        try:
            if member in ("left_click", "right_click", "middle_click", "double_click", "triple_click"):
                pos = self._xy(shot, coord) if coord else g.position()
                button = {"right_click": "right", "middle_click": "middle"}.get(member, "left")
                clicks = {"double_click": 2, "triple_click": 3}.get(member, 1)
                g.click(x=pos[0], y=pos[1], clicks=clicks, interval=0.08, button=button)
            elif member == "mouse_move":
                g.moveTo(*self._xy(shot, coord), duration=0.15)
            elif member == "left_click_drag":
                start = self._xy(shot, args.get("start_coordinate"))
                end = self._xy(shot, coord)
                g.moveTo(*start, duration=0.1)
                g.dragTo(*end, duration=0.4, button="left")
            elif member == "left_mouse_down":
                g.mouseDown(button="left")
            elif member == "left_mouse_up":
                g.mouseUp(button="left")
            elif member == "scroll":
                if coord:
                    g.moveTo(*self._xy(shot, coord), duration=0.1)
                amount = int(args.get("scroll_amount", 3))
                direction = args.get("scroll_direction", "down")
                if direction in ("up", "down"):
                    g.scroll(amount * (1 if direction == "up" else -1) * 100)
                else:
                    g.hscroll(amount * (1 if direction == "right" else -1) * 100)
            elif member == "type":
                g.write(str(args.get("text", "")), interval=0.01)
            elif member == "key":
                keys = self._keys(args.get("text", ""))
                for _ in range(max(1, min(int(args.get("repeat", 1)), 100))):
                    g.hotkey(*keys) if len(keys) > 1 else g.press(keys[0])
            elif member == "hold_key":
                keys = self._keys(args.get("text", ""))
                for k in keys:
                    g.keyDown(k)
                time.sleep(min(float(args.get("duration", 1)), 10))
                for k in reversed(keys):
                    g.keyUp(k)
            else:
                raise ValueError(f"unsupported computer action '{member}'")
        finally:
            for m in reversed(mods):
                g.keyUp(m)
