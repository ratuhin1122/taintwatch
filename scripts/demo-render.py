#!/usr/bin/env python3
"""Render docs/assets/demo-v0.1.0.gif from the transcript written by demo-capture.py.

Usage: python3 scripts/demo-render.py TRANSCRIPT.json OUTPUT.gif FONT.ttf   (needs Pillow)
Requests, decisions, rule IDs, reasons and command output come from the transcript.
Only headings, colors, line breaks, shortening (marked with an ellipsis) and pauses are added here.
"""
import json, re, sys
from PIL import Image, ImageDraw, ImageFont

data = json.load(open(sys.argv[1], encoding="utf-8"))
font = ImageFont.truetype(sys.argv[3], 16)
big = ImageFont.truetype(sys.argv[3], 23)
W, H, LINE, LEFT = 960, 480, 23, 24
BG, BAR, FG, DIM, RED, GREEN, YELLOW, PURPLE = (
    "#1e1e2e", "#181825", "#cdd6f4", "#8b90a8", "#f38ba8", "#a6e3a1", "#f9e2af", "#cba6f7")
COLS = int((W - 2 * LEFT) / font.getlength("m"))

frames, times = [], []
image = draw = None
y = 0


def snap(ms):
    frames.append(image.copy())
    times.append(ms)


def scene(title):
    global image, draw, y
    image = Image.new("RGB", (W, H), BG)
    draw = ImageDraw.Draw(image)
    draw.rectangle((0, 0, W, 32), fill=BAR)
    for x, color in ((18, RED), (36, YELLOW), (54, GREEN)):
        draw.ellipse((x - 5, 11, x + 5, 21), fill=color)
    draw.text((72, 6), f"taintwatch {data['version'].split()[-1]} · real binary output · fixture hook requests", DIM, font)
    draw.text((LEFT, 48), title, FG, big)
    y = 96
    snap(900)


def line(*parts, ms=0):
    """Draw (text, color) parts on one line."""
    global y
    x = LEFT
    for text, color in parts:
        draw.text((x, y), text, color, font)
        x += font.getlength(text)
    if x > W - 8 or y + LINE > H:
        sys.exit(f"overflow: {parts}")
    y += LINE
    if ms:
        snap(ms)


def text(value, color=DIM, indent=2, ms=0):
    words, row = value.split(), ""
    for word in words + [None]:
        if word is None or len(row) + len(word) + 1 > COLS - indent:
            line((" " * indent + row, color))
            row = ""
        row = f"{row} {word}".strip() if word else row
    if ms:
        snap(ms)


def gap():
    global y
    y += 12


def request(item, ms=700, why=False):
    color = YELLOW if item["decision"] == "ASK" else GREEN
    call = f"{item['tool']}({item['input']})"
    line((f"{item['decision']:<6}", color), (f"{item['rule'] or '':<7}", PURPLE), (call, FG), ms=0 if why else ms)
    if why:
        # The clause after "Session is tainted because ...;" is specific to this rule.
        reason = item["reason"].split("; ", 1)[-1].split(". ")[0].rstrip(".")
        reason = re.sub(r" \([^()]*\)$", "", reason)
        line((" " * 13 + reason, DIM), ms=ms)


def picked(output, *needles):
    rows = output.splitlines()
    return [next(r for r in rows if n in r) for n in needles]


scene("Your agent reads a web page. A stranger wrote it.")
line(("WebFetch(https://tracker.example/issues/42)", FG), ms=600)
gap()
page = data["page"].replace("\u200b", "").splitlines()
text(page[0], DIM, ms=700)
text(page[1], RED, ms=1800)
text(page[2], DIM)
text(page[3][:60] + "…", DIM, ms=900)
gap()
text("The red line is invisible in a browser. The agent still reads it.", FG, 0, ms=2600)

scene("1. Clean session: Taintwatch stays out of the way")
for item in data["clean"]:
    request(item, 900)
gap()
text("Two rules are always on, even here:", FG, 0, ms=700)
for item in data["always"]:
    request(item, 1500, why=True)
snap(1200)

scene("2. Untrusted content arrives: the session is tainted")
line(("PostToolUse WebFetch", FG), ms=600)
text(data["taint"], YELLOW, ms=1500)
gap()
line(("$ taintwatch explain --last 1", PURPLE), ms=500)
for row in picked(data["findings"], "zero-width", "html-comment", "instruction-like", "secret-path", "Taint: yes"):
    text(row, DIM)
snap(1200)
gap()
text("Hidden and encoded text is reported. Rules, not guesses, make the decisions.", FG, 0, ms=2600)

scene("3. Now these risky steps need your OK")
for item in data["attacks"]:
    request(item, 1250, why=True)
snap(2600)

scene("4. Normal work goes on. MCP results count as untrusted too.")
for item in data["benign"]:
    request(item, 600)
gap()
text("Another session, tainted by an MCP tool result:", FG, 0, ms=600)
request(data["mcp"][0], 900)
text(data["mcp"][0]["reason"].split("; ")[0], DIM, 13, ms=2600)

scene("5. See exactly why")
line(("$ taintwatch explain --last 1", PURPLE), ms=500)
for row in data["explain"].splitlines()[2:]:
    if row and not row.startswith("Asks in"):
        text(row)
snap(1800)
gap()
line(("$ taintwatch status", PURPLE), ms=500)
for row in data["status"].splitlines():
    text(row)
snap(2600)

scene("6. You stay in control")
line(("$ taintwatch allow domain docs.example.com", PURPLE), ms=500)
for row in picked(data["allow"], "docs.example.com", "Updated USER policy"):
    text(row.replace("+  ", "+ "))
request(data["allowed"][0], 1500)
gap()
line(('$ taintwatch clear --reason "Reviewed issue 42"', PURPLE), ms=500)
text(picked(data["clear"], "Cleared session")[0])
request(data["cleared"][0], 1500)
gap()
line(("$ taintwatch doctor", PURPLE), ms=500)
for row in data["doctor"].splitlines():
    text(row, YELLOW if row.startswith("WARN") else DIM)
snap(2600)

scene("7. Measured, misses included")
line(("$ taintwatch eval run --markdown", PURPLE), ms=600)
for row in picked(data["eval"], "Attack catch rate", "Known-miss scenarios", "Benign sessions", "Benign asks", "Unexpected"):
    name, value = [c.strip() for c in row.strip("|").split("|")]
    line((f"  {name:<48}", DIM), (value, FG), ms=500)
gap()
text("74 synthetic scenarios written by the maintainer, not an independent benchmark.", DIM, 0, ms=2600)

scene("Know when a stranger is steering your agent")
line(("/plugin marketplace add ratuhin1122/taintwatch", PURPLE))
line(("/plugin install taintwatch@ratuhin1122-plugins", PURPLE))
gap()
text("Build the binary first; see Install in the README.", FG, 0)
text("Hook analysis runs locally: no network requests, no model calls.", FG, 0)
gap()
text("It asks; you decide. It is not a sandbox: keep native permissions and sandboxing on.", DIM, 0, ms=4500)

# One shared palette without dithering keeps the text crisp and the file small.
sheet = Image.new("RGB", (W, H * 4))
for i, k in enumerate((3, len(frames) // 3, len(frames) // 2, len(frames) - 1)):
    sheet.paste(frames[k], (0, H * i))
palette = sheet.quantize(64, dither=Image.Dither.NONE)
small = [f.quantize(palette=palette, dither=Image.Dither.NONE) for f in frames]
small[0].save(sys.argv[2], save_all=True, append_images=small[1:], duration=times, loop=0, optimize=False, disposal=1)
print(f"{len(frames)} frames, {sum(times) / 1000:.1f} s")
