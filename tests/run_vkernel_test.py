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
WINE_IMG = "/tmp/compat-linux-wine-root.img"
WINE_STAGE = "/tmp/compat-linux-wine-stage"
PID_FILE = os.path.join(BUILD, "vkernel.pid")
VKERNEL = os.environ.get("VKERNEL", "/var/vkernel/boot/kernel/kernel")
ROOTIMG = os.environ.get("ROOTIMG", "/var/vkernel/rootimg.01")
SUD_VK_KO = os.environ.get("SUD_VK_KO", "/var/vkernel/boot/kernel/sud.ko")
BINMISCCTL = os.environ.get("BINMISCCTL", "/tmp/vkbuild-compat/binmiscctl")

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
echo "=== [vk] compat-linux linux_gs_test --hw-gs ==="
/mnt/compat-linux /mnt/linux_gs_test --hw-gs
if [ -x /mnt/linux_dash ]; then
	echo "=== [vk] compat-linux dynamic linux_dash (glibc 2.36) ==="
	COMPAT_LINUX_ROOT=/mnt/linuxroot /mnt/compat-linux /mnt/linux_dash -c 'echo DYN_DASH_OK pid=$$ host=$(uname -s)'
fi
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


RUN_WINE_SH = """#!/bin/sh
set +e
echo "=== [vk-wine] uname ==="
uname -a
ifconfig lo0 inet 127.0.0.1 up
mount_tmpfs tmpfs /tmp
echo "=== [vk-wine] kldload sud.ko ==="
kldload /mnt/sud.ko
kldstat
echo "=== [vk-wine] mount wine rootfs ==="
mkdir -p /tmp/wineroot
mount -t ufs -o ro /dev/vkd2 /tmp/wineroot
mount_tmpfs -s 1024m tmpfs /tmp/wineroot/tmp
chmod 1777 /tmp/wineroot/tmp
mkdir -p /tmp/wineroot/tmp/wtest /tmp/wineroot/tmp/xdg
chmod 0700 /tmp/wineroot/tmp/wtest /tmp/wineroot/tmp/xdg
echo "=== [vk-wine] wine64 --version ==="
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/tmp \
	/mnt/compat-linux -C /tmp/wineroot /usr/lib/wine/wine64 --version
echo "=== [vk-wine] wine64 wineboot --init ==="
date
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/tmp \
	WINEARCH=win64 WINEPREFIX=/tmp/wtest XDG_RUNTIME_DIR=/tmp/xdg \
	WINEDLLOVERRIDES="mscoree,mshtml=" WINEDEBUG=-all \
	/mnt/compat-linux -C /tmp/wineroot /usr/lib/wine/wine64 wineboot --init >/tmp/wboot.out 2>/tmp/wboot.err
brc=$?
date
echo "WINEBOOT_RC=$brc system32=$(ls /tmp/wineroot/tmp/wtest/drive_c/windows/system32 2>/dev/null | wc -l)"
df -h /tmp/wineroot/tmp
tail -n 20 /tmp/wboot.err
echo "=== [vk-wine] wine64 cmd.exe /c echo WINE_OK ==="
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/tmp \
	WINEARCH=win64 WINEPREFIX=/tmp/wtest XDG_RUNTIME_DIR=/tmp/xdg \
	WINEDLLOVERRIDES="mscoree,mshtml=" WINEDEBUG=-all \
	/mnt/compat-linux -C /tmp/wineroot /usr/lib/wine/wine64 cmd.exe /c echo WINE_OK >/tmp/wine.out 2>/tmp/wine.err
rc=$?
echo "WINE_CMD_RC=$rc"
echo "--- wine.out ---"
cat /tmp/wine.out
echo "--- wine.err ---"
tail -n 40 /tmp/wine.err
echo "=== [vk-wine] cleanup ==="
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/tmp WINEPREFIX=/tmp/wtest \
	/mnt/compat-linux -C /tmp/wineroot /usr/lib/wine/wineserver64 -k >/dev/null 2>&1 || true
sleep 1
killall -9 wineserver64 wine64 compat-linux >/dev/null 2>&1 || true
umount /tmp/wineroot/tmp 2>/dev/null
umount /tmp/wineroot 2>/dev/null
umount /tmp 2>/dev/null
kldunload sud
kldstat
echo "VKERNEL_WINE_TEST_DONE"
"""

RUN_BINMISC_SH = """#!/bin/sh
set -eu
echo "=== [vk-bm] uname ==="
uname -a
ifconfig lo0 inet 127.0.0.1 up
mount_tmpfs tmpfs /tmp
echo "=== [vk-bm] kldload sud.ko ==="
kldload /mnt/sud.ko
kldstat
echo "=== [vk-bm] check default kern.elf64.brand_note_mandatory ==="
bm_def=$(sysctl -n kern.elf64.brand_note_mandatory)
echo "brand_note_mandatory=$bm_def"
test "$bm_def" = "0"

echo "=== [vk-bm] Mode 1: brand_note_mandatory=0 (EI_OSABI=3 branded) ==="
/bin/cp /mnt/linux_hello /tmp/linux_hello_branded
/bin/chmod 0755 /tmp/linux_hello_branded
# Patch byte 7 (EI_OSABI) to 3 (ELFOSABI_LINUX)
/usr/bin/printf '\\003' | /bin/dd of=/tmp/linux_hello_branded bs=1 seek=7 count=1 conv=notrunc 2>/dev/null
if /tmp/linux_hello_branded >/tmp/bm.out 2>/tmp/bm.err; then
	echo "FAIL: branded binary unexpectedly executed before binmiscctl add" >&2
	exit 1
fi
echo "before add: failed cleanly as expected"

/mnt/binmiscctl add linux_branded \
	--interpreter "/mnt/compat-linux -B #a --" \
	--magic "\\x7f\\x45\\x4c\\x46\\x02\\x01\\x01\\x03\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x02\\x00\\x3e\\x00" \
	--mask  "\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\xfe\\xff\\xff\\xff" \
	--size 20 --set-enabled --pre-open
/mnt/binmiscctl list
out=$(/tmp/linux_hello_branded)
echo "branded out: $out"
echo "$out" | /usr/bin/grep -q "running under Linux ABI: sysname=Linux"

/mnt/binmiscctl remove linux_branded
if /tmp/linux_hello_branded >/tmp/bm.out 2>/tmp/bm.err; then
	echo "FAIL: branded binary still executed after binmiscctl remove" >&2
	exit 1
fi
echo "after remove: failed cleanly as expected"

echo "=== [vk-bm] Mode 2: kern.elf64.brand_note_mandatory=1 (no brandelf) ==="
sysctl kern.elf64.brand_note_mandatory=1
test "$(/usr/bin/uname -s)" = "DragonFly"
/mnt/binmiscctl list

/mnt/binmiscctl add linux_x86_64 \
	--interpreter "/mnt/compat-linux -B #a --" \
	--magic "\\x7f\\x45\\x4c\\x46\\x02\\x01\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x02\\x00\\x3e\\x00" \
	--mask  "\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\xfe\\xff\\xff\\xff" \
	--size 20 --set-enabled --pre-open
/mnt/binmiscctl list

echo "=== [vk-bm] direct static Linux ELF tests (no wrapper) ==="
/mnt/linux_hello
/mnt/linux_fs_test
/mnt/linux_net_test
/mnt/linux_proc_test
/mnt/linux_sig_test

echo "=== [vk-bm] direct dynamic glibc PIE + sandwich (Linux -> native sh -> Linux) ==="
sout=$(COMPAT_LINUX_ROOT=/mnt/linuxroot /mnt/linux_dash -c 'echo DYN_DASH_OK host=$(/usr/bin/uname -s) sandwich=$(/bin/sh -c /mnt/linux_hello)')
echo "$sout"
echo "$sout" | /usr/bin/grep -q "DYN_DASH_OK host=DragonFly sandwich=\\[linux_hello\\] running under Linux ABI: sysname=Linux"

echo "=== [vk-bm] shebang -> Linux interpreter directly from native sh ==="
cat > /tmp/test_linux_shebang.sh <<'SHEOF'
#!/mnt/linux_dash
echo SHEBANG_LINUX_OK arg=$1
SHEOF
/bin/chmod 0755 /tmp/test_linux_shebang.sh
shout=$(COMPAT_LINUX_ROOT=/mnt/linuxroot /tmp/test_linux_shebang.sh works)
echo "$shout"
test "$shout" = "SHEBANG_LINUX_OK arg=works"

echo "=== [vk-bm] custom argv[0] via execve ==="
aout=$(/mnt/host_exec_helper exec_argv0 /mnt/linux_argv0_check -login-shell hello618)
echo "$aout"
test "$aout" = "ARGV0=-login-shell ARG1=hello618 UNAME=6.18.0-compat-linux"

echo "=== [vk-bm] custom argv[0] via fexecve (/dev/fd/N fallback) ==="
fout=$(/mnt/host_exec_helper fexec /mnt/linux_argv0_check -fexec-shell fdok)
echo "$fout"
test "$fout" = "ARGV0=-fexec-shell ARG1=fdok UNAME=6.18.0-compat-linux"

echo "=== [vk-bm] cleanup ==="
/mnt/binmiscctl remove linux_x86_64
sysctl kern.elf64.brand_note_mandatory=0
umount /tmp
kldunload sud
echo "VKERNEL_BINMISC_TEST_ALL_PASS"
"""

def stage_binmisc_helpers():
    tc_root = os.path.join(BUILD, "toolchain-root")
    cl = os.path.join(BUILD, "compat-linux")
    if not os.path.isdir(tc_root):
        raise FileNotFoundError(f"Missing toolchain-root for dynamic dash: {tc_root}")

    shutil.copy2(BINMISCCTL, os.path.join(STAGING, "binmiscctl"))

    # Minimal Linux rootfs for dynamic dash and linux_argv0_check
    lr = os.path.join(STAGING, "linuxroot")
    os.makedirs(os.path.join(lr, "lib64"), exist_ok=True)
    os.makedirs(os.path.join(lr, "lib", "x86_64-linux-gnu"), exist_ok=True)
    shutil.copy2(os.path.join(tc_root, "usr", "bin", "dash"), os.path.join(STAGING, "linux_dash"))
    os.chmod(os.path.join(STAGING, "linux_dash"), 0o755)
    shutil.copy2(
        os.path.realpath(os.path.join(tc_root, "lib64", "ld-linux-x86-64.so.2")),
        os.path.join(lr, "lib64", "ld-linux-x86-64.so.2"),
    )
    shutil.copy2(
        os.path.realpath(os.path.join(tc_root, "lib", "x86_64-linux-gnu", "libc.so.6")),
        os.path.join(lr, "lib", "x86_64-linux-gnu", "libc.so.6"),
    )

    # Compile static Linux helper checking argv[0], argv[1], and uname
    argv0_c = os.path.join(STAGING, "linux_argv0_check.c")
    with open(argv0_c, "w") as f:
        f.write(
            '#include <stdio.h>\n'
            '#include <sys/utsname.h>\n'
            'int main(int argc, char **argv) {\n'
            '  struct utsname u;\n'
            '  if (uname(&u) != 0) return 1;\n'
            '  printf("ARGV0=%s ARG1=%s UNAME=%s\\n", argc > 0 ? argv[0] : "", argc > 1 ? argv[1] : "", u.release);\n'
            '  return 0;\n'
            '}\n'
        )
    subprocess.run(
        [cl, "-r", tc_root, os.path.join(tc_root, "usr", "bin", "gcc"),
         "-O2", "-static", argv0_c, "-o", os.path.join(STAGING, "linux_argv0_check")],
        check=True,
    )
    os.remove(argv0_c)

    # Compile static native DragonFly helper for execve(custom argv0) & fexecve
    helper_c = os.path.join(STAGING, "host_exec_helper.c")
    with open(helper_c, "w") as f:
        f.write(
            '#include <fcntl.h>\n'
            '#include <stdio.h>\n'
            '#include <string.h>\n'
            '#include <unistd.h>\n'
            'extern char **environ;\n'
            'int main(int argc, char **argv) {\n'
            '  if (argc != 5) { fprintf(stderr, "usage\\n"); return 2; }\n'
            '  char *nargv[3] = { argv[3], argv[4], NULL };\n'
            '  if (strcmp(argv[1], "exec_argv0") == 0) {\n'
            '    execve(argv[2], nargv, environ);\n'
            '    perror("execve");\n'
            '    return 127;\n'
            '  } else if (strcmp(argv[1], "fexec") == 0) {\n'
            '    int fd = open(argv[2], O_RDONLY);\n'
            '    if (fd < 0) { perror("open"); return 126; }\n'
            '    fexecve(fd, nargv, environ);\n'
            '    perror("fexecve");\n'
            '    return 127;\n'
            '  }\n'
            '  return 2;\n'
            '}\n'
        )
    subprocess.run(
        ["cc", "-O2", "-Wall", "-Wextra", "-static", helper_c,
         "-o", os.path.join(STAGING, "host_exec_helper")],
        check=True,
    )
    os.remove(helper_c)


def stage_wine_image(rebuild=False):
    if os.path.exists(WINE_IMG) and not rebuild:
        return
    trixie = os.path.join(BUILD, "trixie-root")
    if not os.path.isdir(trixie):
        raise FileNotFoundError(f"Missing trixie-root: {trixie}")
    if os.path.exists(WINE_STAGE):
        shutil.rmtree(WINE_STAGE)
    if os.path.exists(WINE_IMG):
        os.remove(WINE_IMG)

    exclude_rel = {
        os.path.join("var", "cache"),
        os.path.join("var", "lib", "apt"),
        os.path.join("usr", "lib", "jvm"),
        os.path.join("usr", "lib", "rustlib"),
        os.path.join("usr", "lib", "go-1.24"),
        os.path.join("usr", "lib", "postgresql"),
        os.path.join("usr", "lib", "gcc"),
        os.path.join("usr", "share", "doc"),
        "tmp",
    }
    lib_dir = os.path.join("usr", "lib", "x86_64-linux-gnu")

    def ignore_fn(dirpath, names):
        rel = os.path.relpath(dirpath, trixie)
        if rel == ".":
            rel = ""
        ignored = []
        for n in names:
            r = os.path.join(rel, n) if rel else n
            if r in exclude_rel:
                ignored.append(n)
            elif rel == lib_dir and (
                n.startswith("librustc_driver")
                or n.startswith("libnode")
                or n.startswith("libLLVM")
                or n.startswith("libvulkan_")
            ):
                ignored.append(n)
        return ignored

    makefs_bin = shutil.which("makefs") or "/usr/sbin/makefs"
    try:
        shutil.copytree(trixie, WINE_STAGE, symlinks=True, ignore=ignore_fn)
        os.makedirs(os.path.join(WINE_STAGE, "tmp"), mode=0o1777, exist_ok=True)
        subprocess.run(
            [makefs_bin, "-t", "ffs", "-s", "2400m", WINE_IMG, WINE_STAGE],
            check=True,
        )
    finally:
        if os.path.exists(WINE_STAGE):
            shutil.rmtree(WINE_STAGE)


def stage_image(agy_mode, agy_args="--help", agy_img_path=AGY_IMG, binmisc_mode=False, wine_mode=False):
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
        (os.path.join(BUILD, "linux_gs_test"), "linux_gs_test"),
    ]:
        if not os.path.exists(src):
            raise FileNotFoundError(f"Missing staged artifact: {src}")
        shutil.copy2(src, os.path.join(STAGING, name))

    if binmisc_mode:
        stage_binmisc_helpers()
    elif not wine_mode:
        linux_dash = os.path.join(BUILD, "linux_dash")
        if os.path.exists(linux_dash):
            shutil.copy2(linux_dash, os.path.join(STAGING, "linux_dash"))
        linuxroot = os.path.join(BUILD, "linuxroot")
        if os.path.isdir(linuxroot):
            shutil.copytree(linuxroot, os.path.join(STAGING, "linuxroot"), symlinks=True)

    run_sh = os.path.join(STAGING, "run_tests.sh")
    if wine_mode:
        script = RUN_WINE_SH
    elif binmisc_mode:
        script = RUN_BINMISC_SH
    elif agy_mode:
        script = RUN_AGY_SH.replace("{AGY_ARGS}", agy_args)
    else:
        script = RUN_TESTS_SH
    with open(run_sh, "w") as f:
        f.write(script)
    os.chmod(run_sh, 0o755)

    if os.path.exists(XCHG_IMG):
        os.remove(XCHG_IMG)

    subprocess.run(
        ["makefs", "-t", "ffs", "-s", "64m" if binmisc_mode else "48m", XCHG_IMG, STAGING],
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
    parser.add_argument("--binmisc", action="store_true")
    parser.add_argument("--wine", action="store_true")
    parser.add_argument("--rebuild-wine", action="store_true")
    parser.add_argument("--agy-args", default="--help")
    args = parser.parse_args()

    agy_any = args.agy or args.agy_glibc
    agy_img_path = AGY_GLIBC_IMG if args.agy_glibc else AGY_IMG
    if args.wine:
        stage_wine_image(rebuild=args.rebuild_wine)
    stage_image(agy_any, args.agy_args, agy_img_path, binmisc_mode=args.binmisc, wine_mode=args.wine)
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
        "2048m" if (agy_any or args.wine) else "512m",
        "-n",
        "2" if args.wine else "1",
        "-R",
        ROOTIMG,
        "-r",
        XCHG_IMG,
    ]
    if args.wine:
        cmd.extend(["-r", WINE_IMG])
    elif agy_any:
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
    overall_deadline = start_ts + (150.0 if args.wine else (90.0 if agy_any else 60.0))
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
    if args.wine:
        normalized = combined.replace("\r", "")
        if (
            "VKERNEL_WINE_TEST_DONE" in normalized
            and "WINE_CMD_RC=0" in normalized
            and "--- wine.out ---\nWINE_OK" in normalized
            and "VKERNEL_TEST_RC=0" in normalized
        ):
            print("\n[run_vkernel_test] WINE SUCCESS")
            return 0
        print("\n[run_vkernel_test] FAILED: wine64 test did not pass", file=sys.stderr)
        return 1
    if agy_any:
        if "VKERNEL_AGY_RUN_DONE" in combined:
            print("\n[run_vkernel_test] AGY TRACE CAPTURED")
            return 0
        print("\n[run_vkernel_test] FAILED: VKERNEL_AGY_RUN_DONE not reached", file=sys.stderr)
        return 1
    if args.binmisc:
        if "VKERNEL_BINMISC_TEST_ALL_PASS" in combined and "VKERNEL_TEST_RC=0" in combined:
            print("\n[run_vkernel_test] BINMISC SUCCESS")
            return 0
        print("\n[run_vkernel_test] FAILED: VKERNEL_BINMISC_TEST_ALL_PASS not found", file=sys.stderr)
        return 1
    if "VKERNEL_SUD_TEST_ALL_PASS" in combined and "VKERNEL_TEST_RC=0" in combined:
        print("\n[run_vkernel_test] SUCCESS")
        return 0
    print("\n[run_vkernel_test] FAILED: expected pass markers not found", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
