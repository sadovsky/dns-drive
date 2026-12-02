#!/usr/bin/env python3
"""Boot the VM, type commands at its shell prompt, then power it off.

usage: scripts/vm-run.py TIMEOUT_SECONDS 'command' ...
Environment is passed through to run-qemu.sh (SERVER, RECORD, ...).
RUNNER picks the launcher (run-qemu.sh, or run-uefi.sh to load the kernel from DNS).
PROMPT is the last character of the guest prompt (default '#'), END the
command that shuts the guest down (default 'poweroff').
"""
import os, select, subprocess, sys, time

timeout = int(sys.argv[1])
cmds = sys.argv[2:] + [os.environ.get("END", "poweroff")]
prompt = os.environ.get("PROMPT", "#").encode()
here = os.path.dirname(os.path.abspath(__file__))
vm = subprocess.Popen([os.path.join(here, os.environ.get("RUNNER", "run-qemu.sh"))], stdin=subprocess.PIPE,
                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
seen, mark, start = b"", 0, time.time()
while time.time() - start < timeout and vm.poll() is None:
    ready, _, _ = select.select([vm.stdout], [], [], 1)
    if ready:
        data = os.read(vm.stdout.fileno(), 65536)
        if not data:
            break
        seen += data
        sys.stdout.write(data.decode("utf8", "replace"))
        sys.stdout.flush()
    # busybox's line editor emits ESC[6n after the prompt; ignore it.
    elif cmds and seen[mark:].replace(b"\x1b[6n", b"").rstrip().endswith(prompt):
        mark = len(seen)
        vm.stdin.write(cmds.pop(0).encode() + b"\n")
        vm.stdin.flush()
if vm.poll() is None:
    print("\n[vm-run: timed out, killing the VM]")
    vm.kill()
    subprocess.run(["pkill", "-f", "[q]emu-system-x86_64"])
    sys.exit(1)
print(f"\n[vm-run: {time.time() - start:.0f}s, exit {vm.returncode}]")
