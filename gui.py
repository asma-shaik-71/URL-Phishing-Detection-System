"""
URL Phishing Detection System
Author: Shaik Asma
Based on HookPhish by Olivier Konaté (https://github.com/0liverFlow/HookPhish),
released under the MIT License.
"""

import customtkinter as ctk
from tkinter import filedialog, messagebox
from PIL import Image, ImageDraw, ImageTk
import tkinter as tk
import random
import phish_detector
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service
from webdriver_manager.chrome import ChromeDriverManager
import time
import tempfile
import webbrowser
import socket
import os
import threading

# =============================
# THEME COLORS (neon blue)
# =============================
BG = "#050d20"            # window background
PANEL = "#0b1a38"         # panel fill
PANEL_BORDER = "#2b7fff"  # bright glowing border
GLOW_OUTER = "#0a1e45"    # soft glow ring around panels
GLOW_OUTER_BORDER = "#123c8a"
INNER_BOX = "#071126"     # console / entry background
INNER_BORDER = "#1f4a8f"
ACCENT = "#1e90ff"
ACCENT_TEXT = "#22b8ff"
BTN_DARK = "#0f2347"
BTN_DARK_BORDER = "#24488a"
BTN_DARK_HOVER = "#17346b"
MUTED = "#8fa6c9"

# =============================
# ICON DRAWING (no external files needed)
# =============================
import math

SS = 8  # supersampling

def _bez(p0, p1, p2, n=24):
    pts = []
    for i in range(n + 1):
        t = i / n
        x = (1-t)**2*p0[0] + 2*(1-t)*t*p1[0] + t**2*p2[0]
        y = (1-t)**2*p0[1] + 2*(1-t)*t*p1[1] + t**2*p2[1]
        pts.append((x, y))
    return pts

def _line(d, pts, w, color):
    d.line(pts, fill=color, width=int(w), joint="curve")
    r = w / 2
    for x, y in (pts[0], pts[-1]):
        d.ellipse((x-r, y-r, x+r, y+r), fill=color)

def _lock(d, S, cx, top, bw, bh, color, w, keyhole_bg=None):
    # body
    x1, x2 = cx - bw/2, cx + bw/2
    y1 = top + bh*0.42
    y2 = top + bh
    d.rounded_rectangle((x1, y1, x2, y2), radius=bw*0.16, fill=color)
    # shackle
    sw = bw*0.62
    sx1, sx2 = cx - sw/2, cx + sw/2
    arc_top = top
    arc_bot = top + bh*0.62
    d.arc((sx1, arc_top, sx2, arc_bot), 180, 360, fill=color, width=int(w))
    _line(d, [(sx1 + w/2, (arc_top+arc_bot)/2), (sx1 + w/2, y1 + 2)], w, color)
    _line(d, [(sx2 - w/2, (arc_top+arc_bot)/2), (sx2 - w/2, y1 + 2)], w, color)
    # keyhole
    if keyhole_bg:
        kr = bw*0.09
        ky = y1 + (y2-y1)*0.42
        d.ellipse((cx-kr, ky-kr, cx+kr, ky+kr), fill=keyhole_bg)
        d.rounded_rectangle((cx-kr*0.45, ky, cx+kr*0.45, ky+(y2-y1)*0.32), radius=kr*0.3, fill=keyhole_bg)

def _draw_icon(kind, size, color, hole="#071126"):
    S = size * SS
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    w = S * 0.075

    if kind in ("shield", "shield_filled"):
        m = S*0.06
        top = (S/2, m)
        sh_l = (m + S*0.04, S*0.2)
        sh_r = (S - m - S*0.04, S*0.2)
        side_l = (m + S*0.04, S*0.52)
        side_r = (S - m - S*0.04, S*0.52)
        bot = (S/2, S - m)
        pts = []
        pts += _bez(top, (S*0.33, S*0.18), sh_l)[:-1]   # top-left curve
        pts += [sh_l]
        pts += _bez(sh_l, (side_l[0], S*0.62), (S*0.5 - S*0.0, bot[1]))[:-1]
        pts += [bot]
        # mirror right side
        right = _bez(bot, (side_r[0], S*0.62), sh_r)[:-1]
        pts += right
        pts += [sh_r]
        pts += _bez(sh_r, (S*0.67, S*0.18), top)
        _line(d, pts + [pts[0]], w, color)
        _lock(d, S, S/2, S*0.27, S*0.30, S*0.40, color, S*0.04)
    elif kind == "lock":
        _lock(d, S, S/2, S*0.08, S*0.64, S*0.84, color, S*0.10, keyhole_bg=hole)
    elif kind == "search":
        r = S*0.30
        cx, cy = S*0.43, S*0.43
        d.ellipse((cx-r, cy-r, cx+r, cy+r), outline=color, width=int(w*1.1))
        a = math.radians(45)
        _line(d, [(cx + r*math.cos(a) + w*0.3, cy + r*math.sin(a) + w*0.3), (S*0.88, S*0.88)], w*1.25, color)
    elif kind == "camera":
        d.rounded_rectangle((S*0.07, S*0.26, S*0.93, S*0.84), radius=S*0.12, outline=color, width=int(w))
        d.rounded_rectangle((S*0.32, S*0.13, S*0.56, S*0.28), radius=S*0.04, fill=color)
        r = S*0.17
        cx, cy = S*0.5, S*0.55
        d.ellipse((cx-r, cy-r, cx+r, cy+r), outline=color, width=int(w))
    elif kind == "doc":
        pts = [(S*0.24, S*0.08), (S*0.60, S*0.08), (S*0.80, S*0.28), (S*0.80, S*0.92), (S*0.24, S*0.92)]
        _line(d, pts + [pts[0]], w, color)
        _line(d, [(S*0.60, S*0.08), (S*0.60, S*0.28), (S*0.80, S*0.28)], w, color)
        for y in (0.50, 0.66, 0.80):
            _line(d, [(S*0.36, S*y), (S*0.68, S*y)], w*0.8, color)
    elif kind == "link":
        # two chain links at 45 degrees
        def link(cx, cy):
            lk = Image.new("RGBA", (S, S), (0, 0, 0, 0))
            ld = ImageDraw.Draw(lk)
            ld.rounded_rectangle((S*0.02, S*0.34, S*0.58, S*0.66), radius=S*0.16, outline=color, width=int(w))
            return lk
        a = link(0, 0).rotate(-45, resample=Image.BICUBIC, center=(S*0.5, S*0.5))
        b = Image.new("RGBA", (S, S), (0, 0, 0, 0))
        bd = ImageDraw.Draw(b)
        bd.rounded_rectangle((S*0.42, S*0.34, S*0.98, S*0.66), radius=S*0.16, outline=color, width=int(w))
        b = b.rotate(-45, resample=Image.BICUBIC, center=(S*0.5, S*0.5))
        img = Image.alpha_composite(img, a)
        img = Image.alpha_composite(img, b)
        d = ImageDraw.Draw(img)
        # connecting bar
        c = S*0.5
        off = S*0.12*0.7071
        _line(d, [(c-off, c+off), (c+off, c-off)], w, color)
    elif kind == "bars":
        for x1, y1, x2 in ((0.12, 0.55, 0.30), (0.41, 0.30, 0.59), (0.70, 0.10, 0.88)):
            d.rounded_rectangle((S*x1, S*y1, S*x2, S*0.90), radius=S*0.04, fill=color)
    return img.resize((size, size), Image.LANCZOS)


def make_icon(kind, size, color):
    img = _draw_icon(kind, size, color)
    return ctk.CTkImage(light_image=img, dark_image=img, size=(size, size))


# =============================
# BACKGROUND CIRCUIT LINES
# =============================
def circuit_traces(w, h, seed=11):
    rnd = random.Random(seed)
    traces = []

    def make(x, y, dx, dy, segs):
        pts = [(x, y)]
        for _ in range(segs):
            L = rnd.randint(30, 110)
            x += dx * L
            y += dy * L
            pts.append((x, y))
            if abs(dx) + abs(dy) == 2:
                dx, dy = rnd.choice([(dx, 0), (0, dy)])
            else:
                sx, sy = rnd.choice([(1, 1), (1, -1), (-1, 1), (-1, -1)])
                dx, dy = (sx, dy if dy else sy) if dx else (dx if dx else sx, sy)
            dx = max(-1, min(1, dx))
            dy = max(-1, min(1, dy))
        return pts

    n = max(40, int(w * h / 14000))
    for _ in range(n):
        side = rnd.choice("LRTB")
        if side == "L":
            x, y, d = 0, rnd.randint(0, h), (1, rnd.choice([0, 0, 1, -1]))
        elif side == "R":
            x, y, d = w, rnd.randint(0, h), (-1, rnd.choice([0, 0, 1, -1]))
        elif side == "T":
            x, y, d = rnd.randint(0, w), 0, (rnd.choice([0, 0, 1, -1]), 1)
        else:
            x, y, d = rnd.randint(0, w), h, (rnd.choice([0, 0, 1, -1]), -1)
        traces.append(make(x, y, d[0], d[1], rnd.randint(2, 4)))
    return traces


# =============================
# APP SETTINGS
# =============================
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

root = ctk.CTk()
root.title("URL Phishing Detection System")
root.geometry("1200x750")
root.minsize(1000, 650)

# Canvas is used as the window background (so the circuit lines can be drawn on it).
# Panels are placed with the SAME grid layout as the original GUI.
background = tk.Canvas(root, bg=BG, highlightthickness=0, bd=0)
background.pack(fill="both", expand=True)

background.grid_columnconfigure(0, weight=2)
background.grid_columnconfigure(1, weight=3)
background.grid_rowconfigure(0, minsize=85)      # header row (title is drawn on canvas)
background.grid_rowconfigure(1, weight=1)

_header_icon_img = ImageTk.PhotoImage(_draw_icon("shield", 48, ACCENT_TEXT))
_title_font = ctk.CTkFont(size=36, weight="bold")


def _crosses(trace, band):
    """True if any part of the trace passes through the band (x1, y1, x2, y2)."""
    bx1, by1, bx2, by2 = band
    for (xa, ya), (xb, yb) in zip(trace[:-1], trace[1:]):
        for i in range(0, 21):
            t = i / 20
            x = xa + (xb - xa) * t
            y = ya + (yb - ya) * t
            if bx1 <= x <= bx2 and by1 <= y <= by2:
                return True
    return False


def draw_background(event=None):
    w = background.winfo_width()
    h = background.winfo_height()
    if w < 50 or h < 50:
        return
    background.delete("bg")

    # title first, so we know exactly where it sits
    title_id = background.create_text(
        w // 2 + 30, 47, text="URL Phishing Detection System",
        font=_title_font, fill=ACCENT_TEXT, tags=("bg", "title"), anchor="center"
    )
    tx1, ty1, tx2, ty2 = background.bbox(title_id)
    background.create_image(
        tx1 - 34, 47, image=_header_icon_img, tags=("bg", "title"), anchor="center"
    )
    # keep-clear zone around icon + title (no lines allowed here)
    band = (tx1 - 90, 0, tx2 + 40, 90)

    # faint grid (skips the title zone)
    for gx in range(0, w, 40):
        if band[0] <= gx <= band[2]:
            background.create_line(gx, band[3], gx, h, fill="#08152e", tags="bg")
        else:
            background.create_line(gx, 0, gx, h, fill="#08152e", tags="bg")
    for gy in range(0, h, 40):
        if gy <= band[3]:
            background.create_line(0, gy, band[0], gy, fill="#08152e", tags="bg")
            background.create_line(band[2], gy, w, gy, fill="#08152e", tags="bg")
        else:
            background.create_line(0, gy, w, gy, fill="#08152e", tags="bg")

    # circuit lines (only the ones that do not touch the title zone)
    for t in circuit_traces(w, h):
        if _crosses(t, band):
            continue
        flat = [c for pt in t for c in pt]
        background.create_line(*flat, fill="#1651ad", width=1, tags="bg")
        x, y = t[-1]
        background.create_oval(x - 3, y - 3, x + 3, y + 3, outline="#2b7fff", tags="bg")

    # glowing window edge
    for i, c in enumerate(["#1a5fd0", "#124a9e", "#0c3677", "#082558", "#061a3d"]):
        background.create_rectangle(i, i, w - 1 - i, h - 1 - i, outline=c, tags="bg")

    background.tag_lower("bg")
    background.tag_raise("title")


_resize_job = None


def _on_resize(event):
    global _resize_job
    if _resize_job:
        root.after_cancel(_resize_job)
    _resize_job = root.after(60, draw_background)


background.bind("<Configure>", _on_resize)


# =============================
# GLOW PANEL HELPER  (same grid positions as the original GUI)
# =============================
def make_glow_panel(column, padx):
    outer = ctk.CTkFrame(
        background,
        corner_radius=22,
        fg_color=GLOW_OUTER,
        border_width=1,
        border_color=GLOW_OUTER_BORDER
    )
    outer.grid(row=1, column=column, padx=padx, pady=20, sticky="nsew")

    inner = ctk.CTkFrame(
        outer,
        corner_radius=18,
        fg_color=PANEL,
        border_width=2,
        border_color=PANEL_BORDER
    )
    inner.pack(fill="both", expand=True, padx=4, pady=4)
    return inner


# =============================
# LEFT PANEL
# =============================
left_panel = make_glow_panel(0, (40, 20))

url_title = ctk.CTkLabel(
    left_panel,
    text="Enter the URL:",
    font=ctk.CTkFont(size=18, weight="bold"),
    text_color="#EAF2FF"
)
url_title.pack(pady=(25, 10))

url_box = ctk.CTkFrame(
    left_panel,
    height=44,
    corner_radius=10,
    fg_color=INNER_BOX,
    border_width=1,
    border_color=INNER_BORDER
)
url_box.pack(padx=30, fill="x")
url_box.pack_propagate(False)

url_icon = ctk.CTkLabel(url_box, text="", image=make_icon("link", 20, ACCENT_TEXT), width=30)
url_icon.pack(side="left", padx=(12, 0))

url_entry = ctk.CTkEntry(
    url_box,
    height=40,
    fg_color="transparent",
    border_width=0,
    text_color="#EAF2FF",
    placeholder_text="https://example.com",
    placeholder_text_color=MUTED
)
url_entry.pack(side="left", fill="both", expand=True, padx=(4, 10), pady=2)

button_frame = ctk.CTkFrame(left_panel, fg_color=PANEL)
button_frame.pack(pady=20)

# =============================
# RIGHT PANEL
# =============================
right_panel = make_glow_panel(1, (20, 40))

results_header = ctk.CTkFrame(right_panel, fg_color=PANEL)
results_header.pack(pady=(20, 10))

results_icon = ctk.CTkLabel(results_header, text="", image=make_icon("bars", 20, ACCENT_TEXT))
results_icon.pack(side="left", padx=(0, 8))

results_title = ctk.CTkLabel(
    results_header,
    text="Scan Results",
    font=ctk.CTkFont(size=18, weight="bold"),
    text_color="#EAF2FF"
)
results_title.pack(side="left")

console_box = ctk.CTkFrame(
    right_panel,
    corner_radius=12,
    fg_color=INNER_BOX,
    border_width=1,
    border_color=INNER_BORDER
)
console_box.pack(fill="both", expand=True, padx=20, pady=(10, 20))

console = ctk.CTkTextbox(
    console_box,
    font=ctk.CTkFont(family="Consolas", size=13),
    fg_color=INNER_BOX,
    text_color="#EAECEE",
    corner_radius=10
)
console.pack(fill="both", expand=True, padx=6, pady=6)

# Placeholder shown on top of the console until a scan happens
placeholder = ctk.CTkFrame(console_box, fg_color=INNER_BOX, corner_radius=10)
placeholder.place(relx=0.5, rely=0.5, relwidth=0.98, relheight=0.98, anchor="center")

placeholder_inner = ctk.CTkFrame(placeholder, fg_color=INNER_BOX)
placeholder_inner.place(relx=0.5, rely=0.5, anchor="center")

placeholder_icon = ctk.CTkLabel(
    placeholder_inner, text="", image=make_icon("shield", 90, "#1f6fe0")
)
placeholder_icon.pack(pady=(0, 15))

placeholder_text = ctk.CTkLabel(
    placeholder_inner,
    text="Scan results will appear here...",
    font=ctk.CTkFont(size=13),
    text_color=MUTED
)
placeholder_text.pack()

# =============================
# THREAT LEVEL CARD
# =============================
threat_title = ctk.CTkLabel(
    left_panel,
    text="Threat Level",
    font=ctk.CTkFont(size=18, weight="bold"),
    text_color="#EAF2FF"
)
threat_title.pack(pady=(20, 10))

risk_bar = ctk.CTkProgressBar(
    left_panel,
    width=320,
    height=18,
    corner_radius=9,
    fg_color="#16284d",
    progress_color=ACCENT
)
risk_bar.set(0)
risk_bar.pack()

risk_percent = ctk.CTkLabel(
    left_panel, text="0%", font=ctk.CTkFont(size=14, weight="bold"), text_color=ACCENT_TEXT
)
risk_percent.pack(pady=5)

risk_status = ctk.CTkLabel(
    left_panel,
    text="IDLE",
    width=170,
    height=42,
    corner_radius=12,
    fg_color="#12305f",
    text_color="#EAF2FF",
    font=ctk.CTkFont(size=14, weight="bold")
)
risk_status.pack(pady=15)

# =============================
# FUNCTIONS
# =============================

def animate_risk_bar(target):

    steps = 40
    current = 0
    step_value = target / steps

    def step():
        nonlocal current
        if current < target:
            current = min(current + step_value, target)
            risk_bar.set(current)
            risk_percent.configure(text=f"{current*100:.1f}%")
            root.after(15, step)
        else:
            risk_bar.set(target)
            risk_percent.configure(text=f"{target*100:.1f}%")

    step()


def scan_url():

    url = url_entry.get().strip()

    if not url:
        messagebox.showwarning("Input Error", "Please enter a URL first!")
        return

    placeholder.place_forget()      # shield wala cover hatao

    scan_btn.configure(state="disabled", text=" Scanning...")
    risk_bar.set(0)
    risk_bar.configure(progress_color=ACCENT)
    risk_percent.configure(text="0.0%", text_color=ACCENT_TEXT)
    risk_status.configure(text="SCANNING", fg_color="#12305f")
    console.delete("1.0", "end")
    console.insert("end", "Scanning... (WHOIS, SSL and redirect checks can take 10-20 seconds)\n")

    def worker():
        try:
            result = phish_detector.detect_phishing(url)
        except Exception as e:
            result = {"risk": "UNKNOWN", "prob": 0.0, "details": f"System Error: {e}"}
        root.after(0, lambda: show_result(result))

    threading.Thread(target=worker, daemon=True).start()


def show_result(result):

    console.delete("1.0", "end")
    console.insert("end", result["details"])

    risk = result["risk"]
    percent = result.get("prob", 0.0)

    if risk == "LOW":
        color = "#2ecc71"

    elif risk == "MEDIUM":
        color = "#f39c12"

    elif risk == "UNKNOWN":
        color = "#7f8c8d"

    else:
        color = "#e74c3c"

    risk_bar.configure(progress_color=color)
    risk_percent.configure(text_color=color)
    animate_risk_bar(percent)
    risk_status.configure(text=risk, fg_color=color)
    scan_btn.configure(state="normal", text=" Scan")


# =============================
# PDF GENERATION
# =============================
def generate_pdf():

    report_text = console.get("1.0", "end").strip()

    if not report_text:
        messagebox.showwarning("No Data", "Please scan a URL first!")
        return

    downloads = os.path.join(os.path.expanduser("~"), "Downloads")
    os.makedirs(downloads, exist_ok=True)

    file_name = "phishing_report_" + time.strftime("%Y%m%d_%H%M%S") + ".pdf"
    pdf_path = os.path.join(downloads, file_name)

    try:
        c = canvas.Canvas(pdf_path)
        y = 750
        c.setFont("Helvetica", 10)

        for line in report_text.split("\n"):
            if y < 40:
                c.showPage()
                c.setFont("Helvetica", 10)
                y = 750
            c.drawString(40, y, line)
            y -= 15

        c.save()
    except Exception as e:
        messagebox.showerror("PDF Error", f"Could not save the PDF:\n{e}")
        return

    messagebox.showinfo("PDF Saved", f"Report saved to:\n{pdf_path}")


# =============================
# FIXED SCREENSHOT FUNCTION
# =============================
def take_screenshot():

    url = url_entry.get().strip()

    if not url:
        messagebox.showwarning("Input Error", "Please enter a URL first!")
        return

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    try:

        domain = url.split("//")[-1].split("/")[0]

        try:
            socket.gethostbyname(domain)
        except:
            messagebox.showwarning("Screenshot Error", "Website could not load")
            return

        options = Options()
        options.add_argument("--headless")
        options.add_argument("--window-size=1200,800")
        options.add_argument("--disable-gpu")
        options.add_argument("--no-sandbox")

        driver = webdriver.Chrome(
            service=Service(ChromeDriverManager().install()),
            options=options
        )

        driver.set_page_load_timeout(10)

        try:
            driver.get(url)
        except:
            driver.quit()
            messagebox.showwarning("Screenshot Error", "Website could not load")
            return

        time.sleep(3)

        temp_path = "temp_preview.png"
        driver.save_screenshot(temp_path)

        driver.quit()

        preview_win = ctk.CTkToplevel(root)
        preview_win.title("Screenshot Preview")
        preview_win.geometry("900x600")
        preview_win.configure(fg_color=BG)
        preview_win.grab_set()

        preview_image = ctk.CTkImage(
            light_image=Image.open(temp_path),
            dark_image=Image.open(temp_path),
            size=(850, 500)
        )

        img_label = ctk.CTkLabel(preview_win, image=preview_image, text="")
        img_label.pack(pady=20)

        close_btn = ctk.CTkButton(
            preview_win,
            text="Close",
            fg_color="#1677ff",
            hover_color="#3b8dff",
            command=preview_win.destroy
        )
        close_btn.pack(pady=10)

    except:
        messagebox.showwarning("Screenshot Error", "Failed to capture screenshot")


# =============================
# BUTTONS
# =============================

scan_btn = ctk.CTkButton(
    button_frame,
    text=" Scan",
    image=make_icon("search", 18, "white"),
    compound="left",
    width=118,
    height=42,
    corner_radius=10,
    font=ctk.CTkFont(size=13, weight="bold"),
    fg_color="#1677ff",
    hover_color="#3b8dff",
    text_color="white",
    command=scan_url
)
scan_btn.pack(side="left", padx=6)

screenshot_btn = ctk.CTkButton(
    button_frame,
    text=" Screenshot",
    image=make_icon("camera", 18, "#cfe0ff"),
    compound="left",
    width=118,
    height=42,
    corner_radius=10,
    font=ctk.CTkFont(size=13),
    fg_color=BTN_DARK,
    hover_color=BTN_DARK_HOVER,
    border_width=1,
    border_color=BTN_DARK_BORDER,
    text_color="#EAF2FF",
    command=take_screenshot
)
screenshot_btn.pack(side="left", padx=6)

pdf_btn = ctk.CTkButton(
    button_frame,
    text=" Generate PDF",
    image=make_icon("doc", 18, "#cfe0ff"),
    compound="left",
    width=118,
    height=42,
    corner_radius=10,
    font=ctk.CTkFont(size=13),
    fg_color=BTN_DARK,
    hover_color=BTN_DARK_HOVER,
    border_width=1,
    border_color=BTN_DARK_BORDER,
    text_color="#EAF2FF",
    command=generate_pdf
)
pdf_btn.pack(side="left", padx=6)

root.mainloop()