#!/usr/bin/env python3
import argparse
import os
import pty
import select
import shutil
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD = os.path.join(ROOT, "build")
STAGING = os.path.join(BUILD, "xchg-staging")
XCHG_IMG = os.path.join(BUILD, "xchg.img")
AGY_IMG = os.path.join(BUILD, "agy.img")
AGY_GLIBC_IMG = os.path.join(BUILD, "agy-glibc.img")
PID_FILE = os.path.join(BUILD, "vkernel.pid")
VKERNEL = "/var/vkernel/boot/kernel/kernel"
ROOTIMG = "/var/vkernel/rootimg.01"
SUD_VK_KO = os.environ.get("SUD_VK_KO", "/var/vkernel/boot/kernel/sud.ko")

RUN_TESTS_SH = """#!/bin/sh
set -eu
echo "=== [vk] uname ==="
uname -a
echo "=== [vk] kldload sud.ko ==="
kldload /mnt/sud.ko
ls -la /dev/sud
kldstat
echo "=== [vk] test_sud ==="
/mnt/test_sud
echo "=== [vk] compat-linux linux_hello ==="
COMPAT_LINUX_TRACE=1 /mnt/compat-linux /mnt/linux_hello
echo "=== [vk] network up lo0 ==="
ifconfig lo0 inet 127.0.0.1 up
echo "=== [vk] compat-linux linux_fs_test ==="
mount_tmpfs tmpfs /tmp
/mnt/compat-linux /mnt/linux_fs_test
echo "=== [vk] compat-linux linux_net_test ==="
/mnt/compat-linux /mnt/linux_net_test
echo "=== [vk] compat-linux linux_proc_test ==="
/mnt/compat-linux /mnt/linux_proc_test
echo "=== [vk] compat-linux linux_sig_test ==="
/mnt/compat-linux /mnt/linux_sig_test
echo "=== [vk] compat-linux dynamic linux_dash (glibc 2.36) ==="
COMPAT_LINUX_ROOT=/mnt/linuxroot /mnt/compat-linux /mnt/linux_dash -c 'echo DYN_DASH_OK pid=$$ host=$(uname -s)'
umount /tmp
echo "=== [vk] kldunload sud ==="
kldunload sud
kldstat
echo "VKERNEL_SUD_TEST_ALL_PASS"
"""

RUN_AGY_SH = """#!/bin/sh
set +e
echo "=== [vk-agy] uname ==="
uname -a
ifconfig lo0 inet 127.0.0.1 up
mount_tmpfs tmpfs /tmp
export HOME=/tmp
mkdir -p /tmp/agy
mount -t ufs -o ro /dev/vkd2 /tmp/agy
echo "=== [vk-agy] ls /tmp/agy ==="
ls -lh /tmp/agy
echo "=== [vk-agy] kldload sud.ko ==="
kldload /mnt/sud.ko
kldstat
echo "=== [vk-agy] run antigravity --version ==="
COMPAT_LINUX_ROOT=/mnt/linuxroot GODEBUG=netdns=go /mnt/compat-linux /tmp/agy/antigravity --version
vrc=$?
echo "AGY_VERSION_RC=$vrc"
echo "=== [vk-agy] run antigravity {AGY_ARGS} ==="
COMPAT_LINUX_ROOT=/mnt/linuxroot GODEBUG=netdns=go COMPAT_LINUX_TRACE=1 /mnt/compat-linux /tmp/agy/antigravity {AGY_ARGS}
rc=$?
echo "AGY_HELP_RC=$rc"
echo "AGY_EXIT_RC=$rc"
echo "=== [vk-agy] dmesg tail ==="
dmesg | tail -n 20
echo "=== [vk-agy] cleanup ==="
umount /tmp/agy 2>/dev/null
kldunload sud 2>/dev/null
echo "VKERNEL_AGY_RUN_DONE"
"""


def stage_image(agy_mode, agy_args="--help", agy_img_path=AGY_IMG):
    if os.path.exists(STAGING):
        shutil.rmtree(STAGING)
    os.makedirs(STAGING, exist_ok=True)

    for src, name in [
        (SUD_VK_KO, "sud.ko"),
        (os.path.join(BUILD, "test_sud"), "test_sud"),
        (os.path.join(BUILD, "compat-linux"), "compat-linux"),
        (os.path.join(BUILD, "linux_hello"), "linux_hello"),
        (os.path.join(BUILD, "linux_fs_test"), "linux_fs_test"),
        (os.path.join(BUILD, "linux_net_test"), "linux_net_test"),
        (os.path.join(BUILD, "linux_proc_test"), "linux_proc_test"),
        (os.path.join(BUILD, "linux_sig_test"), "linux_sig_test"),
    ]:
        if not os.path.exists(src):
            raise FileNotFoundError(f"Missing staged artifact: {src}")
        shutil.copy2(src, os.path.join(STAGING, name))

    linux_dash = os.path.join(BUILD, "linux_dash")
    if os.path.exists(linux_dash):
        shutil.copy2(linux_dash, os.path.join(STAGING, "linux_dash"))
    linuxroot = os.path.join(BUILD, "linuxroot")
    if os.path.isdir(linuxroot):
        shutil.copytree(linuxroot, os.path.join(STAGING, "linuxroot"), symlinks=True)

    run_sh = os.path.join(STAGING, "run_tests.sh")
    script = RUN_AGY_SH.replace("{AGY_ARGS}", agy_args) if agy_mode else RUN_TESTS_SH
    with open(run_sh, "w") as f:
        f.write(script)
    os.chmod(run_sh, 0o755)

    if os.path.exists(XCHG_IMG):
        os.remove(XCHG_IMG)

    subprocess.run(
        ["makefs", "-t", "ffs", "-s", "48m", XCHG_IMG, STAGING],
        check=True,
    )

    if agy_mode and not os.path.exists(agy_img_path):
        raise FileNotFoundError(f"Missing antigravity disk image: {agy_img_path}")


def kill_vkernel(proc):
    if os.path.exists(PID_FILE):
        try:
            with open(PID_FILE, "r") as f:
                pid_str = f.read().strip()
            if pid_str.isdigit():
                subprocess.run(["doas", "kill", "-TERM", pid_str], check=False)
                time.sleep(1.0)
                subprocess.run(["doas", "kill", "-KILL", pid_str], check=False)
        except Exception:
            pass
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--agy", action="store_true")
    parser.add_argument("--agy-glibc", action="store_true")
    parser.add_argument("--agy-args", default="--help")
    args = parser.parse_args()

    agy_any = args.agy or args.agy_glibc
    agy_img_path = AGY_GLIBC_IMG if args.agy_glibc else AGY_IMG
    stage_image(agy_any, args.agy_args, agy_img_path)
    if os.path.exists(PID_FILE):
        try:
            os.remove(PID_FILE)
        except OSError:
            pass

    master_fd, slave_fd = pty.openpty()
    cmd = [
        "doas",
        VKERNEL,
        "-U",
        "-s",
        "-m",
        "2048m" if agy_any else "512m",
        "-n",
        "1",
        "-R",
        ROOTIMG,
        "-r",
        XCHG_IMG,
    ]
    if agy_any:
        cmd.extend(["-r", agy_img_path])
    cmd.extend(["-p", PID_FILE])

    proc = subprocess.Popen(
        cmd,
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        close_fds=True,
    )
    os.close(slave_fd)

    buf = ""
    full_log = []
    state = "wait_shell_prompt"
    start_ts = time.monotonic()
    boot_deadline = start_ts + 45.0
    overall_deadline = start_ts + (90.0 if agy_any else 60.0)
    cmd_sent_ts = None

    try:
        while True:
            now = time.monotonic()
            if state == "wait_shell_prompt" and now > boot_deadline:
                raise TimeoutError("Timed out waiting for vkernel single-user shell prompt")
            if agy_any and cmd_sent_ts is not None and (now - cmd_sent_ts) > 35.0 and state == "wait_exit":
                os.write(master_fd, b"\x03")
                cmd_sent_ts = now + 1000.0
            if now > overall_deadline:
                raise TimeoutError("Timed out waiting for vkernel test completion")

            timeout = min(0.5, max(0.05, overall_deadline - now))
            rlist, _, _ = select.select([master_fd], [], [], timeout)
            if master_fd in rlist:
                try:
                    chunk = os.read(master_fd, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                text = chunk.decode("utf-8", errors="replace")
                sys.stdout.write(text)
                sys.stdout.flush()
                full_log.append(text)
                buf += text
                if len(buf) > 16384:
                    buf = buf[-8192:]

                if state == "wait_shell_prompt":
                    if (
                        "Enter full pathname of shell" in buf
                        or "RETURN for /bin/sh" in buf
                    ):
                        os.write(master_fd, b"\n")
                        buf = ""
                        state = "wait_root_hash"
                elif state == "wait_root_hash":
                    stripped = buf.rstrip(" \r\t")
                    if (
                        stripped.endswith("#")
                        or "\n# " in buf
                        or "\r# " in buf
                        or buf.endswith("# ")
                    ):
                        test_cmd = (
                            "mount -t ufs -o ro /dev/vkd1 /mnt && sh /mnt/run_tests.sh; "
                            "rc=$?; echo \"VKERNEL_TEST_RC=$rc\"; "
                            "umount /mnt 2>/dev/null; halt -q\n"
                        )
                        os.write(master_fd, test_cmd.encode("utf-8"))
                        buf = ""
                        cmd_sent_ts = time.monotonic()
                        state = "wait_exit"
            else:
                if proc.poll() is not None:
                    while True:
                        r2, _, _ = select.select([master_fd], [], [], 0.05)
                        if not r2:
                            break
                        try:
                            chunk = os.read(master_fd, 4096)
                        except OSError:
                            chunk = b""
                        if not chunk:
                            break
                        text = chunk.decode("utf-8", errors="replace")
                        sys.stdout.write(text)
                        sys.stdout.flush()
                        full_log.append(text)
                    break

        proc.wait(timeout=5)
    except Exception as exc:
        print(f"\n[run_vkernel_test] ERROR: {exc}", file=sys.stderr)
        kill_vkernel(proc)
        os.close(master_fd)
        return 1

    os.close(master_fd)
    combined = "".join(full_log)
    if agy_any:
        if "VKERNEL_AGY_RUN_DONE" in combined:
            print("\n[run_vkernel_test] AGY TRACE CAPTURED")
            return 0
        print("\n[run_vkernel_test] FAILED: VKERNEL_AGY_RUN_DONE not reached", file=sys.stderr)
        return 1
    if "VKERNEL_SUD_TEST_ALL_PASS" in combined and "VKERNEL_TEST_RC=0" in combined:
        print("\n[run_vkernel_test] SUCCESS")
        return 0
    print("\n[run_vkernel_test] FAILED: expected pass markers not found", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
