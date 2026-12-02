#!/usr/bin/env python3
"""Record the demo video: real VM sessions in a tmux-style three-pane layout,
rendered to docs/demo.mp4 and docs/demo.gif.

  left          the VM console (firmware, kernel, shell)
  top right     every DNS message, printed by a logging proxy on the host
  bottom right  running totals and the read/write zone's SOA serial

usage: scripts/record-demo.py WORKER_DOH_URL SHELL_RECORD BUSYBOX_RECORD [BROWSER_DEMO_URL]
  e.g. scripts/record-demo.py https://NAME.workers.dev/dns-query shell.example.com linux.example.com
Set KEY_FILE to the TSIG secret of the Worker. Needs ffmpeg, Pillow and pyte.

The VMs reach DNS through `dnsdrive proxy --log true`, which forwards each
message unchanged and prints one line for it. Idle time (boots, network
waits) is shortened on the recorded timeline.
"""
import os, re, select, subprocess, sys, threading, time
import pyte
from PIL import Image, ImageDraw, ImageFont

WORKER, SHELL_RECORD, BUSYBOX_RECORD = sys.argv[1:4]
BROWSER_URL = sys.argv[4] if len(sys.argv) > 4 else ""   # shown on the closing card
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
ZONE = os.environ.get("ZONE", "dnsdrive.test")
DNSDRIVE = os.path.join(ROOT, "client/target/x86_64-unknown-linux-musl/release/dnsdrive")
FPS, MAX_GAP, BULK_SPEEDUP = 12, 0.7, 0.25
WORKER_PORT, PUBLIC_PORT = 5361, 5362

# Pane geometry in character cells: (column, row, columns, rows).
PANES = {
    "vm": (0, 1, 84, 35),
    "dns": (85, 1, 57, 24),
    "zone": (85, 26, 57, 10),
}
TITLES = {"vm": " VM console ", "dns": " DNS messages (logging proxy on the host) ", "zone": " totals "}
# The note() calls below are emitted on the host between commands.
COLS, ROWS = 142, 37   # including borders and the status line

events = []   # (time on the video timeline, pane, text)
clock = 0.0
last_real = time.time()
status = "dns-drive"


def emit(pane, text, dt=0.0):
    global clock
    clock += dt
    events.append((clock, pane, text))


def pause(seconds):
    emit("vm", "", seconds)


# ---- the two right-hand panes ---------------------------------------------------

totals = {"queries": 0, "updates": 0, "fetched": 0, "written": 0, "serial": None, "first": None}
ANSI = re.compile(r"\x1b\[[0-9;]*m")
SIZE = re.compile(r"([0-9.]+) (KiB|B)\b")


def human(n):
    if n >= 1 << 20:
        return "%.1f MiB" % (n / (1 << 20))
    return "%.0f KiB" % (n / 1024) if n >= 1024 else "%d B" % n


def draw_totals():
    serial = totals["serial"]
    moved = "" if serial is None or serial == totals["first"] else "  \x1b[1;33m+%d\x1b[0m" % (serial - totals["first"])
    lines = [
        "",
        "  %s SOA serial  \x1b[1m%s\x1b[0m%s" % (ZONE, "?" if serial is None else format(serial, ","), moved),
        "  \x1b[2m(goes up by one for every UPDATE)\x1b[0m",
        "",
        "  DNS queries   \x1b[1;36m%8s\x1b[0m   fetched  %s" % (format(totals["queries"], ","), human(totals["fetched"])),
        "  DNS updates   \x1b[1;33m%8s\x1b[0m   written  %s" % (format(totals["updates"], ","), human(totals["written"])),
    ]
    emit("zone", "\x1b[2J\x1b[H" + "\r\n".join(lines))


def log_line(line):
    """One line from a logging proxy: show it and add it to the totals."""
    plain = ANSI.sub("", line)
    size = SIZE.search(plain)
    nbytes = int(float(size.group(1)) * (1024 if size.group(2) == "KiB" else 1)) if size else 0
    if plain.startswith("UPDATE"):
        totals["updates"] += 1
        totals["written"] += nbytes
    else:
        totals["queries"] += 1
        totals["fetched"] += nbytes
    emit("dns", "\r\n" + line)
    draw_totals()


def watch_serial():
    """Background: poll the zone's SOA serial straight from the Worker."""
    while True:
        try:
            out = subprocess.run([DNSDRIVE, "serial", "--server", WORKER, "--zone", ZONE],
                                 capture_output=True, timeout=10).stdout.strip()
            totals["polled"] = int(out)
        except Exception:
            pass
        time.sleep(1.0)


proxies = []


def start_proxy(upstream, port):
    proc = subprocess.Popen([DNSDRIVE, "proxy", "--server", upstream, "--listen", "127.0.0.1:%d" % port,
                             "--log", "true"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    os.set_blocking(proc.stdout.fileno(), False)
    proxies.append([proc, b""])


def pump(seconds, vm=None):
    """Copy output from the VM and the proxies to the recording for up to
    `seconds`. Returns True if the VM printed anything."""
    global last_real
    fds = [p[0].stdout for p in proxies] + ([vm.proc.stdout] if vm else [])
    ready, _, _ = select.select(fds, [], [], seconds)
    got_vm = False
    step = min(time.time() - last_real, MAX_GAP) if ready else 0.0
    for fd in ready:
        if vm and fd is vm.proc.stdout:
            data = os.read(fd.fileno(), 65536)
            if data:
                emit("vm", data.decode("utf8", "replace"), step)
                step = 0.0
                vm.seen += data
                got_vm = True
            continue
        for entry in proxies:
            if entry[0].stdout is fd:
                entry[1] += os.read(fd.fileno(), 65536) or b""
                while b"\n" in entry[1]:
                    line, entry[1] = entry[1].split(b"\n", 1)
                    # Bulk transfers are hundreds of near-identical lines;
                    # play them at several times real speed.
                    emit("vm", "", step * BULK_SPEEDUP)
                    step = 0.0
                    log_line(line.decode("utf8", "replace"))
    if ready:
        last_real = time.time()
    polled = totals.get("polled")
    if polled is not None and polled != totals["serial"]:
        totals["serial"] = polled
        if totals["first"] is None:
            totals["first"] = polled
        draw_totals()
    return got_vm


def settle(seconds):
    """Let late proxy lines and serial changes arrive."""
    end = time.time() + seconds
    while time.time() < end:
        pump(0.2)


# ---- the left pane -------------------------------------------------------------

def title(*lines):
    emit("vm", "\x1b[2J\x1b[H\r\n")
    for i, line in enumerate(lines):
        emit("vm", "  \x1b[1;%dm%s\x1b[0m\r\n" % (36 if i == 0 else 37, line))
    emit("vm", "\r\n")
    pause(4)


def note(text):
    emit("vm", "\x1b[1;33m  %s\x1b[0m\r\n" % text)
    pause(1.5)


def typed(command):
    emit("vm", "\x1b[1;32mhost$\x1b[0m ")
    for ch in command:
        emit("vm", ch, 0.025)
    emit("vm", "\r\n", 0.4)


def host(command, shown=None):
    """Type a command at the host prompt, run it for real, show its output."""
    typed(shown or command)
    out = subprocess.run(command, shell=True, capture_output=True, cwd=ROOT).stdout
    emit("vm", out.decode("utf8", "replace").replace("\n", "\r\n"), 0.3)
    pause(1.5)


class VM:
    def __init__(self, shown, prompt, runner="run-qemu.sh", **env):
        global last_real
        typed(shown)
        self.prompt = prompt.encode()
        self.proc = subprocess.Popen([os.path.join(HERE, runner)], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                     env={**os.environ, **env})
        self.seen = b""
        self.at_prompt = False
        last_real = time.time()

    def wait_prompt(self, timeout=300):
        if self.at_prompt:
            return
        start = time.time()
        while time.time() - start < timeout:
            if not pump(0.6, self) and self.seen.replace(b"\x1b[6n", b"").rstrip().endswith(self.prompt):
                self.seen = b""
                self.at_prompt = True
                return
            if self.proc.poll() is not None:
                break
        tail = self.seen[-400:].decode("utf8", "replace")
        self.proc.kill()
        subprocess.run(["pkill", "-f", "[q]emu-system-x86_64"])
        raise SystemExit("VM did not reach a prompt; last output:\n" + tail)

    def run(self, command, hold=1.8):
        global last_real
        self.wait_prompt()
        pause(0.8)
        self.at_prompt = False
        for ch in command:
            self.proc.stdin.write(ch.encode())
            self.proc.stdin.flush()
            last_real = time.time() - 0.04
            pump(0.05, self)
        pause(0.3)
        last_real = time.time()
        self.proc.stdin.write(b"\n")
        self.proc.stdin.flush()
        self.seen = b""
        pump(2, self)
        pause(hold)

    def finish(self, command):
        global last_real
        self.wait_prompt()
        pause(0.8)
        self.at_prompt = False
        last_real = time.time()
        self.proc.stdin.write(command.encode() + b"\n")
        self.proc.stdin.flush()
        while self.proc.poll() is None:
            pump(0.5, self)
        while pump(0.2, self):
            pass
        settle(2.5)
        pause(1.5)


def scene(name):
    global status
    status = name
    emit("status", name)


def record():
    start_proxy(WORKER, WORKER_PORT)
    start_proxy("tcp://1.1.1.1:53", PUBLIC_PORT)
    threading.Thread(target=watch_serial, daemon=True).start()
    settle(2.5)
    draw_totals()
    emit("dns", "\x1b[2m  waiting for DNS traffic ...\x1b[0m")

    scene("dns-drive")
    title("This is what Big Hard Drive doesn't want you to know about Linux!",
          "",
          "dns-drive: Linux that boots from DNS. The VM here has no disk.",
          "Every byte of the system arrives as DNS TXT records.",
          "",
          "On the right: each DNS message as it happens, and running totals.")

    scene("1/3  everything from DNS")
    title("1. Everything from DNS: kernel, initramfs and a writable disk",
          "UEFI firmware starts a 52 KB loader. It pulls the kernel out of 240 TXT records",
          "on a DNS server running on Cloudflare Workers. Alpine's root is ~560 more.",
          "Reads are TXT queries. Writes are RFC 2136 UPDATEs signed with TSIG.")
    typed("dnsdrive proxy --log true --listen :%d --server %s &" % (WORKER_PORT, WORKER))
    pause(1)
    via_http = "http://10.0.2.2:%d/dns-query" % WORKER_PORT
    via_tcp = "tcp://10.0.2.2:%d" % WORKER_PORT
    shown = "BOOT_SERVER=%s SERVER=%s scripts/run-uefi.sh" % (via_http, via_tcp)
    vm = VM(shown, "#", runner="run-uefi.sh", BOOT_SERVER=via_http, SERVER=via_tcp)
    vm.run("df -h / | tail -1")
    vm.wait_prompt()
    note("Now write a file. Watch for UPDATEs and the serial on the right.")
    vm.run('echo "written to DNS at $(date)" > /root/note; sync', hold=3)
    vm.finish("poweroff")
    note("The machine is off; the write lives in the zone. Boot it again:")
    vm = VM(shown, "#", runner="run-uefi.sh", BOOT_SERVER=via_http, SERVER=via_tcp)
    vm.run("cat /root/note", hold=3)
    vm.run("uname -r; ls /sys/firmware/efi | head -3", hold=2.5)
    vm.finish("poweroff")

    scene("2/3  one ordinary TXT record")
    title("2. A whole userland in ONE ordinary TXT record",
          "A 2.6 KB static binary with no C library: init and a shell with ls, cat, ps ...",
          "Stored as plain text in a normal hosted DNS zone, fetched through 1.1.1.1.",
          "(From here on a kernel boots locally and fetches the rest.)")
    host("dig +short +tcp TXT %s @1.1.1.1 | cut -c1-80 | head -4" % SHELL_RECORD)
    typed("dnsdrive proxy --log true --listen :%d --server tcp://1.1.1.1:53 &" % PUBLIC_PORT)
    public = "tcp://10.0.2.2:%d" % PUBLIC_PORT
    vm = VM("SERVER=%s RECORD=%s scripts/run-qemu.sh" % (public, SHELL_RECORD), "$",
            SERVER=public, RECORD=SHELL_RECORD)
    vm.run("help")
    vm.run("ls /")
    vm.run("cat /proc/version")
    vm.run("echo stored in ram > /tmp/x")
    vm.run("cat /tmp/x")
    vm.finish("exit")

    scene("3/3  busybox in 117 records")
    title("3. Busybox, split across more than a hundred TXT records",
          "The same idea with a real shell, vi, grep, wget: p0, p1, p2 ... under one name.")
    host("dig +short +tcp TXT %s @1.1.1.1" % BUSYBOX_RECORD)
    vm = VM("SERVER=%s RECORD=%s scripts/run-qemu.sh" % (public, BUSYBOX_RECORD), "#",
            SERVER=public, RECORD=BUSYBOX_RECORD)
    vm.run("ls /bin | wc -l; ps | head -4")
    vm.run("echo hello dns | tr a-z A-Z | sed 's/DNS/from DNS/'")
    vm.run("wget -q -O - http://example.com | grep -o '<title>.*</title>'", hold=2.5)
    vm.finish("poweroff")

    if BROWSER_URL:
        scene("dns-drive")
        title("Or skip the VM: it also boots in a browser tab", BROWSER_URL)
    pause(2)
    for proc, _ in proxies:
        proc.kill()


# ---- rendering -----------------------------------------------------------------

COLORS = {"default": "#c9d1d9", "black": "#484f58", "red": "#ff7b72", "green": "#7ee787",
          "brown": "#e3b341", "blue": "#79c0ff", "magenta": "#d2a8ff", "cyan": "#56d4dd",
          "white": "#ffffff"}
BG, BORDER = "#0d1117", "#30363d"


def render(out_mp4, out_gif):
    font = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 15)
    bold = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf", 15)
    cw, ch = 9, 19
    width, height = 1280, 720
    ox, oy = (width - COLS * cw) // 2, (height - ROWS * ch) // 2
    screens = {name: pyte.Screen(g[2], g[3]) for name, g in PANES.items()}
    streams = {name: pyte.Stream(screen) for name, screen in screens.items()}
    bar = "dns-drive"
    ffmpeg = subprocess.Popen(
        ["ffmpeg", "-y", "-loglevel", "error", "-f", "rawvideo", "-pix_fmt", "rgb24",
         "-s", "%dx%d" % (width, height), "-r", str(FPS), "-i", "-",
         "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "24", out_mp4], stdin=subprocess.PIPE)

    def cell(x, y):
        return ox + x * cw, oy + y * ch

    frame, index, t = None, 0, 0.0
    end = events[-1][0]
    while t <= end:
        changed = frame is None
        while index < len(events) and events[index][0] <= t:
            _, pane, text = events[index]
            if pane == "status":
                bar = text
            elif text:
                streams[pane].feed(text)
            index += 1
            changed = True
        if changed:
            image = Image.new("RGB", (width, height), BG)
            draw = ImageDraw.Draw(image)
            # Borders: a line above each pane with its title, and the divider.
            for name, (px, py, pc, pr) in PANES.items():
                x0, y0 = cell(px, py - 1)
                draw.line([x0, y0 + ch // 2, x0 + pc * cw, y0 + ch // 2], fill=BORDER)
                tx = x0 + 2 * cw
                draw.rectangle([tx, y0, tx + len(TITLES[name]) * cw, y0 + ch - 1], fill=BG)
                draw.text((tx, y0), TITLES[name], font=bold, fill="#8b949e")
            dx, dy = cell(84, 0)
            draw.line([dx + cw // 2, dy + ch // 2, dx + cw // 2, oy + 36 * ch], fill=BORDER)
            for name, (px, py, pc, pr) in PANES.items():
                screen = screens[name]
                for y in range(pr):
                    row = screen.buffer[y]
                    for x in range(pc):
                        c = row[x]
                        if c.data != " ":
                            draw.text(cell(px + x, py + y), c.data, font=bold if c.bold else font,
                                      fill=COLORS.get(c.fg, COLORS["default"]))
            cx, cy = cell(PANES["vm"][0] + screens["vm"].cursor.x, PANES["vm"][1] + screens["vm"].cursor.y)
            draw.rectangle([cx, cy + 2, cx + cw - 1, cy + ch - 2], fill="#8b949e")
            # Status line, tmux style.
            sx, sy = cell(0, 36)
            draw.rectangle([sx, sy, sx + COLS * cw, sy + ch - 1], fill="#238636")
            draw.text((sx + cw, sy), "[dns-drive] 0:demo*", font=bold, fill="#0d1117")
            draw.text((sx + (COLS - len(bar) - 1) * cw, sy), bar, font=bold, fill="#0d1117")
            frame = image.tobytes()
        ffmpeg.stdin.write(frame)
        t += 1.0 / FPS
    ffmpeg.stdin.close()
    ffmpeg.wait()
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", out_mp4, "-vf",
                    "fps=6,scale=960:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=32[p];[b][p]paletteuse=dither=none",
                    out_gif], check=True)
    print("wrote %s and %s (%.0f seconds)" % (out_mp4, out_gif, end))


if __name__ == "__main__":
    try:
        record()
    finally:
        for proc, _ in proxies:
            proc.kill()
    os.makedirs(os.path.join(ROOT, "docs"), exist_ok=True)
    render(os.path.join(ROOT, "docs", "demo.mp4"), os.path.join(ROOT, "docs", "demo.gif"))
