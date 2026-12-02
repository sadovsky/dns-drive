#!/usr/bin/env python3
"""Record the demo video: real VM sessions, rendered to docs/demo.mp4 and .gif.

usage: scripts/record-demo.py WORKER_DOH_URL SHELL_RECORD BUSYBOX_RECORD [BROWSER_DEMO_URL]
  e.g. scripts/record-demo.py https://NAME.workers.dev/dns-query shell.example.com linux.example.com
Set KEY_FILE to the TSIG secret of the Worker. Needs ffmpeg, Pillow and pyte.
Idle time (boots, network waits) is shortened on the recorded timeline.
"""
import os, select, subprocess, sys, time
import pyte
from PIL import Image, ImageDraw, ImageFont

WORKER, SHELL_RECORD, BUSYBOX_RECORD = sys.argv[1:4]
BROWSER_URL = sys.argv[4] if len(sys.argv) > 4 else ""   # shown on the closing card
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
ZONE = os.environ.get("ZONE", "dnsdrive.test")
DNSDRIVE = os.path.join(ROOT, "client/target/x86_64-unknown-linux-musl/release/dnsdrive")
COLS, ROWS, FPS, MAX_GAP = 104, 30, 12, 0.7

events = []   # (time on the video timeline, bytes written to the terminal)
clock = 0.0


def emit(data, dt=0.0):
    global clock
    clock += dt
    events.append((clock, data))


def pause(seconds):
    emit(b"", seconds)


def title(*lines):
    emit(b"\x1b[2J\x1b[H\r\n")
    for i, line in enumerate(lines):
        emit(("  \x1b[1;%dm%s\x1b[0m\r\n" % (36 if i == 0 else 37, line)).encode())
    emit(b"\r\n")
    pause(3.5)


def host(command, shown=None):
    """Show a command being typed at a host prompt, run it for real, show its output."""
    emit(b"\x1b[1;32mhost$\x1b[0m ")
    for ch in shown or command:
        emit(ch.encode(), 0.03)
    emit(b"\r\n", 0.4)
    out = subprocess.run(command, shell=True, capture_output=True, cwd=ROOT).stdout
    emit(out.replace(b"\n", b"\r\n"), 0.3)
    pause(1.5)
    return out.decode("utf8", "replace").strip()


class VM:
    def __init__(self, shown, prompt, runner="run-qemu.sh", **env):
        emit(b"\x1b[1;32mhost$\x1b[0m ")
        for ch in shown:
            emit(ch.encode(), 0.03)
        emit(b"\r\n", 0.4)
        self.prompt = prompt.encode()
        self.proc = subprocess.Popen([os.path.join(HERE, runner)], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                     env={**os.environ, **env})
        self.seen = b""
        self.last = time.time()

    def pump(self, seconds):
        """Copy VM output to the recording for `seconds`; True if anything arrived."""
        ready, _, _ = select.select([self.proc.stdout], [], [], seconds)
        if not ready:
            return False
        data = os.read(self.proc.stdout.fileno(), 65536)
        if not data:
            return False
        now = time.time()
        emit(data, min(now - self.last, MAX_GAP))
        self.last = now
        self.seen += data
        return True

    def wait_prompt(self, timeout=240):
        start = time.time()
        while time.time() - start < timeout:
            if not self.pump(0.6) and self.seen.replace(b"\x1b[6n", b"").rstrip().endswith(self.prompt):
                self.seen = b""
                return
            if self.proc.poll() is not None:
                break
        tail = self.seen[-400:].decode("utf8", "replace")
        self.proc.kill()
        subprocess.run(["pkill", "-f", "[q]emu-system-x86_64"])
        raise SystemExit("VM did not reach a prompt; last output:\n" + tail)

    def run(self, command, hold=1.8):
        self.wait_prompt()
        pause(0.8)
        self.last = time.time()
        for ch in command:
            self.proc.stdin.write(ch.encode())
            self.proc.stdin.flush()
            self.pump(0.05)
            self.last = time.time() - 0.04
        pause(0.3)
        self.last = time.time()
        self.proc.stdin.write(b"\n")
        self.proc.stdin.flush()
        self.seen = b""
        self.pump(2)
        pause(hold)

    def finish(self, command):
        self.wait_prompt()
        pause(0.8)
        self.last = time.time()
        self.proc.stdin.write(command.encode() + b"\n")
        self.proc.stdin.flush()
        while self.proc.poll() is None:
            self.pump(0.5)
        while self.pump(0.2):
            pass
        pause(1.5)


def record():
    title("This is what Big Hard Drive doesn't want you to know about Linux!",
          "",
          "dns-drive: Linux that boots from DNS. The VM below has no disk.",
          "Every byte of the system arrives as DNS TXT records.")

    plain = WORKER.replace("https://", "http://")
    serial = "%s serial --server %s --zone %s" % (DNSDRIVE, WORKER, ZONE)
    shown_serial = "dnsdrive serial --server %s --zone %s" % (WORKER, ZONE)
    shown_uefi = "BOOT_SERVER=%s SERVER=%s scripts/run-uefi.sh" % (plain, WORKER)

    title("1. Everything from DNS: kernel, initramfs and a writable disk",
          "UEFI firmware starts a 52 KB loader. It pulls the kernel out of 240 TXT records on a",
          "DNS server running on Cloudflare Workers. Alpine's root filesystem is ~560 more.",
          "Reads are TXT queries. Writes are RFC 2136 UPDATE messages signed with TSIG.")
    emit(b"\x1b[1;33m  The zone's SOA serial goes up by one with every update:\x1b[0m\r\n")
    before = host(serial, shown_serial)
    vm = VM(shown_uefi, "#", runner="run-uefi.sh", BOOT_SERVER=plain, SERVER=WORKER)
    vm.run("df -h / | tail -1")
    vm.run('echo "written to DNS at $(date)" > /root/note; sync', hold=2.5)
    vm.finish("poweroff")
    emit(("\r\n\x1b[1;33m  The machine is off. The write is in the zone: the serial was %s before.\x1b[0m\r\n" % before).encode())
    host(serial, shown_serial)
    emit(b"\x1b[1;33m  Boot it again:\x1b[0m\r\n")
    pause(1.5)
    vm = VM(shown_uefi, "#", runner="run-uefi.sh", BOOT_SERVER=plain, SERVER=WORKER)
    vm.run("cat /root/note", hold=3)
    vm.run("uname -r; ls /sys/firmware/efi | head -3", hold=2.5)
    vm.finish("poweroff")

    title("2. A whole userland in ONE ordinary TXT record",
          "A 2.6 KB static binary with no C library: init and a shell with ls, cat, ps ...",
          "Stored as plain text in a normal hosted DNS zone, fetched through 1.1.1.1.",
          "(From here on a kernel boots locally and fetches the rest.)")
    host("dig +short +tcp TXT %s @1.1.1.1 | cut -c1-100 | head -4" % SHELL_RECORD)
    vm = VM("SERVER=tcp://1.1.1.1:53 RECORD=%s scripts/run-qemu.sh" % SHELL_RECORD, "$",
            SERVER="tcp://1.1.1.1:53", RECORD=SHELL_RECORD)
    vm.run("help")
    vm.run("ls /")
    vm.run("cat /proc/version")
    vm.run("echo stored in ram > /tmp/x")
    vm.run("cat /tmp/x")
    vm.finish("exit")

    title("3. Busybox, split across more than a hundred TXT records",
          "The same idea with a real shell, vi, grep, wget: p0, p1, p2 ... under one name.")
    host("dig +short +tcp TXT %s @1.1.1.1" % BUSYBOX_RECORD)
    vm = VM("SERVER=tcp://1.1.1.1:53 RECORD=%s scripts/run-qemu.sh" % BUSYBOX_RECORD, "#",
            SERVER="tcp://1.1.1.1:53", RECORD=BUSYBOX_RECORD)
    vm.run("ls /bin | wc -l; ps | head -4")
    vm.run("echo hello dns | tr a-z A-Z | sed 's/DNS/from DNS/'")
    vm.run("wget -q -O - http://example.com | grep -o '<title>.*</title>'", hold=2.5)
    vm.finish("poweroff")

    if BROWSER_URL:
        title("Or skip the VM: it also boots in a browser tab",
              BROWSER_URL)
    pause(2)


COLORS = {"default": "#c9d1d9", "black": "#484f58", "red": "#ff7b72", "green": "#7ee787",
          "brown": "#e3b341", "blue": "#79c0ff", "magenta": "#d2a8ff", "cyan": "#56d4dd",
          "white": "#ffffff"}
BG = "#0d1117"


def render(out_mp4, out_gif):
    font = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 15)
    bold = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf", 15)
    cw, ch, pad = 9, 19, 14
    width, height = COLS * cw + 2 * pad, ROWS * ch + 2 * pad
    width += width % 2
    height += height % 2
    screen = pyte.Screen(COLS, ROWS)
    stream = pyte.Stream(screen)
    ffmpeg = subprocess.Popen(
        ["ffmpeg", "-y", "-loglevel", "error", "-f", "rawvideo", "-pix_fmt", "rgb24",
         "-s", "%dx%d" % (width, height), "-r", str(FPS), "-i", "-",
         "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "24", out_mp4], stdin=subprocess.PIPE)
    frame, index, t = None, 0, 0.0
    end = events[-1][0]
    while t <= end:
        changed = frame is None
        while index < len(events) and events[index][0] <= t:
            stream.feed(events[index][1].decode("utf8", "replace"))
            index += 1
            changed = True
        if changed:
            image = Image.new("RGB", (width, height), BG)
            draw = ImageDraw.Draw(image)
            for y in range(ROWS):
                row = screen.buffer[y]
                for x in range(COLS):
                    cell = row[x]
                    if cell.data != " ":
                        draw.text((pad + x * cw, pad + y * ch), cell.data,
                                  font=bold if cell.bold else font,
                                  fill=COLORS.get(cell.fg, COLORS["default"]))
            cx, cy = pad + screen.cursor.x * cw, pad + screen.cursor.y * ch
            draw.rectangle([cx, cy + 2, cx + cw - 1, cy + ch - 2], fill="#8b949e")
            frame = image.tobytes()
        ffmpeg.stdin.write(frame)
        t += 1.0 / FPS
    ffmpeg.stdin.close()
    ffmpeg.wait()
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", out_mp4, "-vf",
                    "fps=6,split[a][b];[a]palettegen=max_colors=32[p];[b][p]paletteuse=dither=none",
                    out_gif], check=True)
    print("wrote %s and %s (%.0f seconds)" % (out_mp4, out_gif, end))


if __name__ == "__main__":
    record()
    os.makedirs(os.path.join(ROOT, "docs"), exist_ok=True)
    render(os.path.join(ROOT, "docs", "demo.mp4"), os.path.join(ROOT, "docs", "demo.gif"))
