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

Make sure the `sud` kernel module is loaded (`doas kldload sud`):

```sh
compat-linux /path/to/linux-x86_64-binary [args...]
```

Environment variables:

- `COMPAT_LINUX_ROOT`: Linux rootfs overlay directory (default: `/compat/linux`)
- `COMPAT_LINUX_TRACE`: Enable syscall trace logging to stderr when set

## Scripts & Tests

- `scripts/bootstrap_debian.py`: Build a minimal Debian 12 (bookworm) rootfs under `/compat/linux`.
- `scripts/compat-linux-shell`: Launch an interactive Debian bash session via `compat-linux`.
- `scripts/compat-linux-ssh`: Forced-command SSH wrapper (`authorized_keys` `command=...`) for presenting a Linux x86_64 SSH environment while passing native DragonFly tools straight through.
- `scripts/compat-linux-probe`: Offline self-check for the SSH wrapper.
- `tests/`: Minimal static Linux ELF tests (`linux_hello`, `linux_fs_test`, `linux_net_test`, `linux_proc_test`, `linux_sig_test`), SUD test (`test_sud`), and vkernel64 runner (`run_vkernel_test.py`).
