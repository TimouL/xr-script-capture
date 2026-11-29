"""Pull XR captures from the test phone, disassemble any new .bin files,
and push the readable .dis.txt results back to the phone so they can be
read in the XR script capture app.

Flow (the capture module itself only writes .js / .bin / index.jsonl /
status.log into the shared dir; this script does the rest on the VM):
  phone XRScriptCapture/ --scp--> captures/XRScriptCapture/ (mirror)
  each new *.bin --qbc_dis.py--> *.dis.txt (same dir, same stem)
  new *.dis.txt --scp--> phone XRScriptCapture/

Usage: python3 pull-and-disassemble.py [--no-push] [--mirror DIR]
Idempotent: a .bin that already has a .dis.txt next to it is skipped.
"""
import os
import subprocess
import sys

SSH = ["ssh", "-F", "/home/hatch/.ssh/config",
       "-o", "UserKnownHostsFile=/home/hatch/.ssh/known_hosts",
       "-o", "ConnectTimeout=25", "android1"]
SCP_BASE = ["scp", "-F", "/home/hatch/.ssh/config",
            "-o", "UserKnownHostsFile=/home/hatch/.ssh/known_hosts",
            "-o", "ConnectTimeout=25"]
REMOTE_DIR = "/sdcard/Android/media/com.eg.android.AlipayGphone/XRScriptCapture/"
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
DEFAULT_MIRROR = os.path.join(REPO, "captures")

def run(cmd, retries=3):
    for attempt in range(1, retries + 1):
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode == 0:
            return r
        print("  attempt %d/%d failed: %s" % (attempt, retries, (r.stderr or r.stdout).strip()[:200]))
    return r

def main():
    no_push = "--no-push" in sys.argv
    mirror = DEFAULT_MIRROR
    for a in sys.argv[1:]:
        if a.startswith("--mirror="):
            mirror = a.split("=", 1)[1]
    remote_cap = os.path.join(mirror, "XRScriptCapture")
    os.makedirs(mirror, exist_ok=True)

    print("== pull captures from phone ==")
    r = run(SCP_BASE + ["-r", "android1:" + REMOTE_DIR, mirror + "/"])
    if r.returncode != 0:
        print("pull failed, aborting")
        return 1
    bins = sorted(f for f in os.listdir(remote_cap) if f.endswith(".bin"))
    print("  %d .bin captures in mirror" % len(bins))

    print("== disassemble new .bin files ==")
    to_push = []
    for name in bins:
        stem = name[:-4]
        dis = os.path.join(remote_cap, stem + ".dis.txt")
        if os.path.exists(dis):
            continue
        src = os.path.join(remote_cap, name)
        r = subprocess.run(
            [sys.executable, os.path.join(HERE, "qbc_dis.py"), src, dis],
            capture_output=True, text=True)
        print("  %s -> %s" % (name, os.path.basename(dis)))
        if r.returncode != 0:
            print("    FAILED: %s" % (r.stderr or r.stdout).strip()[:300])
            continue
        last = (r.stdout or "").strip().splitlines()
        if last:
            print("    " + last[-1])
        to_push.append(dis)

    if not to_push:
        print("  nothing new to disassemble")
    if no_push:
        print("== push skipped (--no-push) ==")
        return 0

    print("== push .dis.txt back to phone ==")
    for dis in to_push:
        r = run(SCP_BASE + [dis, "android1:" + REMOTE_DIR])
        if r.returncode == 0:
            print("  pushed %s" % os.path.basename(dis))
        else:
            print("  FAILED to push %s" % os.path.basename(dis))
    print("done: %d new disassemblies, %d pushed back" % (len(to_push), len(to_push)))
    return 0

if __name__ == "__main__":
    sys.exit(main())
