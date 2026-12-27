# compat-linux

Userspace Linux x86_64 ABI compatibility runtime for DragonFly BSD, built on top of the Syscall User Dispatch (`sud(4)`) kernel module.

## Architecture

- **Kernel (`sud.ko`)**: Lives in the DragonFly BSD kernel tree (`sys/dev/misc/sud`, `sys/sys/sud.h`). Exposes `/dev/sud` to redirect syscalls originating outside the translator's RIP range back to a userspace trampoline without putting Linux ABI logic in the kernel.
- **Userspace (`compat-linux`, this repository)**:
  - `runtime/compat_linux.c`: Static ELF64 loader (linked at `0x40000000`), `PT_INTERP` / `auxv` setup, and `/dev/sud` configuration.
  - `runtime/trampoline.S`: Host `%gs`-based reentrancy selector and register frame trampoline.
  - `runtime/translator.c` + `runtime/dfly_syscall.h`: Freestanding Linux x86_64 → DragonFly BSD syscall translator, `/compat/linux` path overlay, `/proc/self/*` emulation, `epoll`/`eventfd`/`timerfd`/`signalfd`/`inotify`, signal delivery, and transparent `execve` passthrough for native DragonFly binaries.
- **Linux Rootfs (`/compat/linux`)**: Minimal Debian bookworm runtime bootstrapped by `scripts/bootstrap_debian.py`.

## Build & Install

Requires `<sys/sud.h>` (either installed in `/usr/include/sys/sud.h`, `/usr/src/sys`, or specified via `SYSDIR=/path/to/DragonFlyBSD/sys`):

```sh
make
doas make install
```

## Usage

Make sure the `sud` kernel module is loaded (`doas kldload sud`). With the Linux rootfs installed at `/compat/linux`, **no environment variables are required**:

```sh
compat-linux [-r <sysroot>] [-t] [-h] [--] <linux-elf64-binary> [args...]
```

Options (CLI flags take precedence over optional environment variables and are inherited across `execve`):

- `-r, --root <dir>`: Linux sysroot overlay directory (default: `/compat/linux`, env fallback: `COMPAT_LINUX_ROOT`)
- `-t, --trace`: Enable syscall trace logging to stderr (env fallback: `COMPAT_LINUX_TRACE`)
- `-h, --help`: Show usage and exit
- `--`: Stop option parsing before the guest binary

### Shadow Root Rules

For read/lookup operations on absolute paths, `compat-linux` checks `<sysroot><path>` first and falls back to the host path if missing (`O_CREAT` never writes into the sysroot):

| Rule | Paths | Behavior |
|---|---|---|
| Host-only `/etc` | `/etc/resolv.conf`, `/etc/hosts`, `/etc/passwd`, `/etc/group`, `/etc/localtime` | Always resolved on host |
| Shadowed trees | `/lib`, `/lib64`, `/usr/lib`, `/usr/lib64`, `/etc`, `/usr/share`, `/var/lib/dpkg`, `/var/lib/apt`, `/var/cache/apt` | `<sysroot><path>` if present, else host |
| Host-native | `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/usr/local`, `/home`, `/tmp`, `/dev`, `/proc`, `/sys`, etc. | Always resolved on host |

Linux-only `IP_RECVERR` / `IPV6_RECVERR` socket options are accepted as no-ops and `sendmmsg(2)` is translated over `sendmsg(2)` so glibc `resolv` DNS works directly without `GODEBUG=netdns=go`. With `/compat/linux/etc/ssl` shadowed, default CA certificates resolve without `SSL_CERT_FILE`.

### Zero-Env Examples

```sh
env -i compat-linux /compat/linux/usr/bin/getent ahosts example.com
env -i compat-linux /compat/linux/usr/bin/openssl s_client -connect example.com:443 -brief </dev/null
env -i compat-linux -r /path/to/sysroot -t /path/to/linux-binary
```

## Scripts & Tests

- `scripts/bootstrap_debian.py`: Build a minimal Debian 12 (bookworm) rootfs under `/compat/linux` (including `etc/ssl/cert.pem` and `etc/host.conf`).
- `scripts/compat-linux-shell`: Launch an interactive Debian bash session via `compat-linux`.
- `scripts/compat-linux-ssh`: Forced-command SSH wrapper (`authorized_keys` `command=...`) for presenting a Linux x86_64 SSH environment (only sets session `PATH`) while passing native DragonFly tools straight through.
- `scripts/compat-linux-probe`: Offline self-check for the SSH wrapper (verifies zero `GODEBUG`/`SSL_CERT_FILE`, glibc DNS, GNU tools, and native `/usr/bin/uname` passthrough).
- `tests/`: Minimal static Linux ELF tests (`linux_hello`, `linux_fs_test`, `linux_net_test`, `linux_proc_test`, `linux_sig_test`), SUD test (`test_sud`), and vkernel64 runner (`run_vkernel_test.py`).
