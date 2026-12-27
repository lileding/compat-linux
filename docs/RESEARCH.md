# DragonFly BSD 运行 Antigravity (`agy` CLI + SSH Host) 技术调研与架构方案

## 1. 背景与最终目标

### 1.1 工作场景与硬约束

* **主力开发环境**：一台 DragonFly BSD 物理机（`dfly`），包含多份体量很大的 Git 源码树（如内核与系统树），所有编译与内核/用户态测试都在这台裸机上完成。
* **客户端习惯**：习惯使用 macOS 上的 Antigravity 桌面 App，但目前只能在 macOS 本地建项目，再由 Agent 拼接大量 `ssh dfly "<cmd>"` 远程执行，存在转义脆弱、连接开销、交互体验割裂的问题。
* **硬性约束**：
  1. **不把超大 Git 树同步/复制到 macOS**：拒绝双向同步延迟与磁盘冗余。
  2. **不用虚拟机（VM）做编译**：避免内核/系统级大型工程编译的性能折损。
  3. **减少或消灭 `ssh dfly cmd` 包装层**：Agent 工具与终端直接在 `dfly` 裸机执行，子进程编译与测试必须 100% 跑在原生 DragonFly BSD 上。

### 1.2 终极双目标

1. **目标一（`agy` CLI）**：在 `dfly` 物理机上直接原生启动并稳定运行官方 `agy` 终端客户端。
2. **目标二（App SSH Host）**：让 macOS 上的 Antigravity 桌面 App 通过原生 **SSH Host** 机制直接连入 `dfly`，使文件读写、搜索、工作区 diff、终端与 Agent 执行全部留在 `dfly` 物理机，且编译/测试子进程无损耗调用原生 DragonFly BSD 工具链。

---

## 2. 官方平台限制与 DragonFly BSD 现状

### 2.1 Antigravity SSH Host 官方限制

根据官方文档 `ssh.md` 与安装脚本 `install.sh`，Antigravity App (`v2.33.0+`) 连接 SSH Host 的远端硬性要求如下：

* **远端 OS**：仅支持 64 位 Linux（`x86_64` / `arm64`）且要求 `glibc 2.26+`（如 Ubuntu 18.04+、Debian 10+、RHEL 8+）。
* **明确不支持**：BSD（DragonFly BSD / FreeBSD）、macOS、Windows 以及 `musl` 系 Linux（如 Alpine，会触发 `UNSUPPORTED_HOST`）。
* **SSH 与目录要求**：`sshd_config` 需开启 `AllowTcpForwarding yes`（或 `local`）；具备可写、可执行的 `$HOME`（服务端部署在 `~/.antigravity-hub-server/`，状态数据在 `~/.gemini/`）；远端需具备出网 HTTPS 访问能力。
* **底层机理**：桌面 App 连入后会自动在远端探测 `uname -s` 与 `glibc`，并在 `~/.antigravity-hub-server/` 部署闭源服务端（二进制内可见 `language_server_linux_x64` 与 `antigravity-hub` 模式相关字符串）。

### 2.2 DragonFly BSD 兼容层现状

* DragonFly BSD 已于 **2016 年 8 月**彻底移除了遗留的 32 位 Linux 兼容层（`sys/emulation/linux`），且**从未实现过 64 位（`x86_64`）Linux ABI 兼容层（Linuxulator）**。
* 因此 `dfly` 内核当前既不能直接加载 Linux ELF64，也不能执行 Linux `syscall`。

---

## 3. 官方 Linux x86_64 二进制逆向分析实测 (`v1.5.23`)

从官方 manifest（`linux_amd64.json`、`linux_amd64_musl.json`）拉取并解包了两个官方 Linux x86_64 压缩包，分别分析其中的 `antigravity` 二进制。

### 3.1 两个发行版本对比

| 对比维度 | `linux-x64` (`glibc/antigravity`) | `linux-x64-musl` (`musl/antigravity`) |
| :--- | :--- | :--- |
| **压缩包 / 解压大小** | 100 MiB / `286,528,488 B` (~273 MiB) | 93.1 MiB / `256,940,560 B` (~245 MiB) |
| **ELF 类型** | `ELF 64-bit LSB pie executable, x86-64`, stripped | `ELF 64-bit LSB executable, x86-64`, stripped |
| **加载基址 / PIE** | PIE（基址 `0x0`，运行时 ASLR） | **非 PIE 固定地址**（从 `0x200000` 起加载，0 号页空闲） |
| **链接与解释器** | 动态链接，`PT_INTERP` = `/lib64/ld-linux-x86-64.so.2` | **全静态链接**（无 `PT_INTERP`，无 `DT_NEEDED`） |
| **动态库依赖 (`DT_NEEDED`)** | 7 个：`libresolv.so.2`, `libpthread.so.0`, `libm.so.6`, `libdl.so.2`, `librt.so.1`, `libc.so.6`, `ld-linux-x86-64.so.2` | 无 |
| **符号版本与动态符号** | 302 个 `*UND*` 符号；最高 `GLIBC_2.26` (`reallocarray`) + `GLIBC_PRIVATE` (`_dl_get_tls_static_info`) | 无动态符号表 |
| **`.note.ABI-tag`** | `GNU/Linux 3.2.0` | `GNU/Linux 3.2.0` |
| **`.text` 中 `0f 05` 字节对** | 947 处（`mov $imm` 匹配 82 种 syscall 号） | 1,088 处（`mov $imm` 匹配 129 种 syscall 号） |
| **反汇编真实 `syscall` 指令** | — | **795 处**（其余 ~293 处为数据/立即数/跳转表假阳性） |

### 3.2 四个关键架构发现

1. **“假 musl”实测**：`linux-x64-musl` 通道下的二进制**并非链接自 musl libc**，而是使用 Google 内部 **GRTE v5 glibc**（二进制内含 `/usr/grte/v5/...`、`glibc.malloc.*`、`glibc.elision.*`、`Fatal glibc error` 等特征）构建的全静态 ELF。这大幅降低了早期兼容验证门槛——不需要维护动态 `ld-linux` 与全套 glibc `.so`。
2. **无内嵌 JS 引擎 / 无运行时 JIT 生成 `syscall`**：全量检索确认 `v8::internal`、`v8::Isolate`、`node::Environment`、`QuickJS` 命中均为 `0`（粗扫命中的 `V8` 仅为短字节巧合）。整个程序为 **100% AOT 静态机器码**，运行时不会动态生成新的 `syscall` 指令，非常适合静态二进制翻译。
3. **四语言/运行时混编单体巨兽（`google3` 工具链）**：
   * **Go 1.28 (`CGO_ENABLED`)**：`.go.buildinfo` 为 `go1.28-20261102-RC01 ... X:fieldtrack,boringcrypto,nogolistexportnewformat`；`google3/third_party/jetski/language_server`（含 `language_server_pb`、`search/path_ripgrep.go`、`cli/acp`）直接编入同一二进制。
   * **Google C++ 运行时**：`.comment` 含 `Linker: LLD google3-trunk`、`google3 clang version 9999.0.0`；内嵌 **TCMalloc**（`google_malloc`、`malloc_hook`、`__rseq_abi`）、**Abseil**、**BoringSSL**、**Protobuf**、**ICU 数据**（`uprv_getICUData_*`）、**SQLite**（C-to-Go hook trampoline）及 `google3/thread` Fiber/ThreadManager。
   * **Rust 静态库**：`.comment` 含 `rustc version 1.102.0-nightly (b8794ab3b 2026-11-27)`，存在 `rustc_demangle`、`absl_log_rust_bridge_init`、`std::sys::fs::unix::try_statx`。
   * **内嵌 Linux 沙盒 `exebox`**：含 `unshare`、`pivot_root`、`mount`、`seccomp(SET_MODE_FILTER, TSYNC / NEW_LISTENER)`、`landlock_create_ruleset` / `landlock_add_rule` / `landlock_restrict_self`、`prctl(PR_SET_NO_NEW_PRIVS / PR_CAP_AMBIENT)`、`pidfd_open` / `pidfd_wait`、`io_uring_*` 及 15 处 `ptrace` 立即数调用。
4. **CLI 与 App SSH Host 同源**：二进制内存在 `REMOTE_LS_PATH="${EXTRACT_DIR}/Jetski - Insiders/resources/app/extensions/antigravity/bin/language_server_linux_x64"` 以及 `interactive auth is only supported in antigravity-hub mode and is unavailable in cli, standalone, or stubby-auth modes`，说明 CLI 与 App SSH Host 服务端共享同一套 `google3/third_party/jetski` 内核，但 App 的 `language_server_linux_x64`（hub 模式）与 CLI 入口存在模式与部署差异。

### 3.3 必需 vs 可绕过的 Linux 内核接口盘点

* **必须模拟的核心面（启动与运行刚需）**：
  * **TLS 与线程初始化**：`PT_TLS`（`memsz=0x588`）、`arch_prctl(ARCH_SET_FS)`、Linux `clone` 线程创建（`CLONE_VM | CLONE_THREAD | CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID`）、`set_tid_address`、`set_robust_list`、`futex`（静态版 `.text` 中直接立即数调用 53 处）。
  * **信号与 Go 异步抢占**：`rt_sigaction`、`rt_sigprocmask`、`sigaltstack`、`tgkill`/`tkill`，以及与 Linux `ucontext_t`/`sigcontext` 寄存器布局精确匹配的 `rt_sigreturn`（Go 运行时依赖 `SIGURG` 抢占与 `SIGSEGV` nil 捕获）。
  * **异步 I/O 与文件事件**：`epoll_create1` / `epoll_ctl` / `epoll_wait` / `epoll_pwait`（Go `netpoll_epoll.go` 与 C++）、`inotify_init` / `inotify_add_watch` / `inotify_rm_watch`（`fsnotify`）、`timer_create` / `timer_settime`。
  * **文件系统、内存与系统信息**：`uname`（必须返回 Linux 且版本 `>= 3.2.0`，否则 GRTE static libc 启动直接报 `FATAL: kernel too old`）、`openat`、`newfstatat`、`statx`、`getdents64`、`mremap`、`process_vm_readv`、`getrandom`、`ioctl`（`TCGETS`/`TCSETS`/`TIOCGWINSZ` 终端控制）。
  * **伪文件系统**：61 处 `/proc/self/`（`/proc/self/exe`、`/proc/self/maps`、`/proc/self/fd`）、`/proc/stat`、`/sys/fs/cgroup/cpu`、`/dev/shm`、`/dev/ptmx`。
* **可低成本规避/降级项**：
  * **DNS 解析**：静态 GRTE glibc 内含 `libnss_dns.so.2` 字符串（默认 `getaddrinfo` 会尝试 `dlopen`），设置环境变量 `GODEBUG=netdns=go` 可强制 Go 走纯 Go DNS 解析器（直读 `/etc/resolv.conf`），彻底绕开静态 NSS `dlopen` 坑。
  * **`rseq`**：返回 `-ENOSYS`，TCMalloc 自动回退常规 thread cache。
  * **`exebox` 沙盒**：关闭沙盒模式后，`seccomp`、`landlock_*`、`unshare`、`pivot_root`、`io_uring_*` 等直接返回 `-ENOSYS`。

---

## 4. 已评估并排除的替代方案复盘

| 方案 | 排除原因 |
| :--- | :--- |
| **macOS 本地工作区 + Mutagen / SSHFS 实时同步** | 多份超大 Git 树同步延迟高、占用双倍存储且易断链冲突，违背不复制 Git 树约束。 |
| **Linux VM (NVMM/QEMU) + NFS 共享源码** | DragonFly 裸机大工程编译性能损失严重，且引入额外 VM 运维复杂度。 |
| **`dfly` 上单跑自定义 MCP Server（不运行 `agy`）** | 可解决文件操作与远程执行，但无法在 `dfly` 跑 `agy` CLI，也无法获得 Antigravity App 原生 SSH Host 的 `@file` 与 Files Changed 视图，未达成终极双目标。 |
| **`LD_PRELOAD` 拦截 / 用户态 `ptrace` 全拦截** | 静态版无动态符号表无法 `LD_PRELOAD`；`.text` 存在 795 处裸 `syscall`，DragonFly 缺少 `SYSCALL_USER_DISPATCH`/`SECCOMP_RET_USER_NOTIF`，纯 `ptrace` 拦截高频 `futex`/`clock_gettime` 性能与并发信号语义均不可接受。 |
| **在 `dfly` 内核从零重写完整 `linux64.ko`** | 纯内核侧维护全套 Linux ABI（`epoll`、`inotify`、`futex`、信号帧、`linprocfs`）内核入侵面大、调试成本高；若把绝大部分转译逻辑放在用户态，内核仅保留极薄钩子会干净得多。 |

---

## 5. 核心方案设计：Syscall 拦截 + 用户态 Linux 转译层

利用 `musl/antigravity` **纯 AOT、固定地址加载（`0x200000`）、全静态链接**的特性，以及原生子进程 `execve` 透传机制，整体架构如下：

```mermaid
flowchart TD
    App["macOS Antigravity App 客户端"] -->|OpenSSH 隧道| SSHD["dfly OpenSSH 服务端"]
    CLI["dfly 终端用户"] -->|"运行 agy (静态/动态)"| Guest["Linux x86_64 Guest 代码 (%fs 独占 TLS)"]
    SSHD -->|"启动兼容壳 + language_server"| Guest

    Guest -->|"拦截机制: 内核 ~100行 SUD 或 zpoline (0f05->ffd0)"| Tramp["汇编跳板 (切到 %gs 独立 Host 栈)"]
    Tramp --> Trans["Freestanding 用户态 Linux 转译层 (-nostdlib)"]

    Trans -->|"clone/futex"| LWP["DragonFly lwp_create + umtx_sleep/wakeup"]
    Trans -->|"epoll/inotify/timerfd"| KQ["DragonFly kqueue (类 epoll-shim / libinotify)"]
    Trans -->|"rt_sigaction/rt_sigreturn"| Sig["信号号映射 + ucontext_t 转换 + 延迟投递"]
    Trans -->|"/proc/self/* 虚拟化"| Proc["/proc/curproc/map 重排 + fd/exe 模拟"]
    Trans -->|"execve (git/make/cc/sh)"| Native["DragonFly 原生子进程 (零转译损耗)"]
```

### 5.1 拦截 `0f 05` 的三条技术路线对比

| 拦截路线 | 实现原理 | 优点 | 风险与注意事项 |
| :--- | :--- | :--- | :--- |
| **路线 A：纯用户态 `zpoline` 静态二进制翻译** | 基于 `llvm-objdump` 反汇编精确识别 **795 处真实 `syscall` (`0f 05`)**，原地等长替换为 2 字节 `ff d0` (`callq *%rax`)；因静态版加载于 `0x200000`，0 号页空闲，在 `0x0..0x1ff` 填 `nop` 并在 `0x200` 放跳板（此时 `%rax` 仍存 syscall 号）。 | 零内核代码修改（仅需允许 `mmap(0, ..., MAP_FIXED)`）；不改变任何指令长度和跳转偏移。 | 1. **必须先静态审计 795 处位置是否使用 `-128(%rsp)` Red Zone**（`callq *%rax` 会压入 8 字节返回地址）；<br>2. **绝不可用 guest `%rsp` 跑转译层**（Go 2KB 小栈与 `nosplit` 限制），跳板必须立即切到 `%gs` 上的 host 栈；<br>3. 严禁盲扫字节流替换（存在 ~293 处 `0f 05` 假阳性）。 |
| **路线 B：基本块邻近指令重排 + 5 字节 `call rel32`** | 将 `mov $nr, %eax; syscall` 等常见 5+ 字节邻近序列覆写为 `call rel32` 到相邻跳板。 | 不需要映射 0 号页，也不会改写 guest `%rsp` Red Zone。 | 需校验跳转目标不落入被覆写指令中间，对 257 MiB stripped ELF 的静态 CFG 分析复杂度高于 `zpoline`。 |
| **路线 C（推荐）：DragonFly 内核极简 `SYSCALL_USER_DISPATCH` (SUD) + 100% 用户态转译** | 在 DragonFly `amd64` `Xfast_syscall` 入口增加约 100 行 per-proc 开关：检查进入内核时的 `RIP` 是否位于 `[guest_start, guest_end)` 区间；若在区间内则直接跳回用户态预设入口与转译栈，区间外（转译层自身所发系统调用）直通 DragonFly 内核。 | **内核零 Linux ABI 污染**；0 反汇编误伤；0 Red Zone 破坏；**无视 `agy` 后台自更新**；天然兼容后续挂载动态链接器 `ld-linux` 跑 App SSH Host 服务端。 | 需要自行维护一个极小内核补丁；若后续对 `futex`/`clock_gettime` 性能敏感，可对热点函数补充局部 `zpoline` 免陷阱路径。 |

### 5.2 用户态转译层的 6 个核心子系统

1. **Freestanding 运行时与 TLS 严格隔离（`-nostdlib`）**：
   * Linux guest（Go 1.28 的 `-8(%fs)` goroutine 指针 + GRTE glibc TCB）与 DragonFly 原生 libc **都会争抢 `%fs`**。
   * 转译层必须以 `-nostdlib` 编译，直接通过内联汇编调用 DragonFly 原生 syscall；转译层自身的每线程控制块（host 栈指针、tid、pending signal 队列、errno 缓冲）全部放在 **`%gs`**（`sysarch(AMD64_SET_GSBASE)`），把 **`%fs` 100% 独占让给 Linux guest**，切换上下文时无需频繁切换 `FSBASE`。
2. **线程与同步（`clone` + `futex`）**：
   * `clone`（带 `CLONE_THREAD | CLONE_VM | CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID`）映射至 DragonFly `lwp_create(2)`，新 LWP 启动桩先初始化 `%gs`（host）与 `%fs`（guest `newtls`）再回到 guest。
   * `futex` 基础语义映射到 DragonFly `umtx_sleep(2)` / `umtx_wakeup(2)`；对 `umtx` 未覆盖的 `FUTEX_WAIT_BITSET`、`FUTEX_REQUEUE`、`FUTEX_WAKE_OP` 与绝对超时时钟，在转译层维护轻量的用户态 hash-bucket 等待队列补齐。
3. **信号翻译与 Go 异步抢占安全机制**：
   * 拦截 `rt_sigaction`，转换 Linux 与 DragonFly 之间的信号编号差异（如 `SIGURG` Linux=23 vs DragonFly=16、`SIGUSR1`/`SIGUSR2`/`SIGCHLD`/`SIGCONT` 等）与 `sigset_t`。
   * 发生信号时，将 DragonFly `ucontext_t` 中的通用寄存器与 XMM 状态重排为 Linux `ucontext_t` 并压入 guest 信号栈（遵守 `sigaltstack`）；`rt_sigreturn` 时写回被 Go 修改的 `RIP`/`RSP`。
   * **关键安全防护**：当 `SIGURG` 打在转译层 C 代码执行期间时，**必须延迟投递**（判断打断时的 `RIP` 是否在 guest 区间，或使用每线程原子标记在退出转译层前补发），防止 Go 运行时展开转译层栈导致崩溃。
4. **事件循环与文件监听（`epoll` + `inotify` + `timerfd`）**：
   * 在转译层内基于 `kqueue` 实现事件多路复用与文件变更监听（可直接参考/裁剪 BSD 社区 `epoll-shim` 与 `libinotify-kqueue` 的核心算法），重点保证 `EPOLLET` (`EV_CLEAR`)、同一 fd 读写双 filter 合并以及 `close(fd)` 自动摘除的语义一致性。
5. **ABI 常量/结构体翻译与 `/proc` 虚拟化**：
   * 完整转换 `errno` 映射表、`openat` `O_*` 标志、`mmap` `MAP_*` 标志、`sockaddr`（BSD 1 字节 `sa_len` vs Linux 2 字节 `sa_family`）、`stat`/`newfstatat`/`statx`、`getdents64`、`ioctl` 终端控制码（`TCGETS`/`TCSETS`/`TIOCGWINSZ`）及 `uname`（伪造 `Linux 6.6.0`）。
   * 拦截对 `/proc/self/exe`、`/proc/self/fd`、`/proc/self/maps`（读取 DragonFly `/proc/curproc/map` 并实时格式化为 Linux maps 输出）的访问。
6. **子进程原生透传与动态 SSH Host 扩展**：
   * 当 `agy` 或 `language_server` 调用 `execve` 启动 `sh`、`git`、`make`、`cc` 等 DragonFly 原生二进制时，转译层识别目标为非 Linux ELF（或 DragonFly 原生二进制），**直接放行给原生 `execve`**，实现编译测试零性能损耗。
   * 后续面向目标二（App SSH Host）时，由于 `~/.antigravity-hub-server/` 预期运行动态链接版本（需要 `ld-linux-x86-64.so.2` 与 `glibc >= 2.26`），需在 `/compat/linux/lib64` 准备一份最小 Linux glibc 运行时，并在转译层补充极简 ELF64 用户态加载器（加载 `PT_INTERP` 并构造 Linux `auxv`）以及在 SSH 环境/探针层返回 Linux `uname` 与 glibc 信息。

---

## 6. 分阶段实施路线图

* **Phase 0：全量静态审计（前置验证）**
  * 编写脚本对 `musl/antigravity` 已解码的 **795 处 `syscall` 指令**逐一导出上下文：按 Go runtime / GRTE glibc / C++ / Rust 分类，确认是否存在依赖 Red Zone 的叶函数，并梳理出包括间接调用在内的全量 Linux syscall 清单。
* **Phase 1：拦截基座 + Freestanding 最小转译核**
  * 确定拦截路线（推荐 `dfly` 内核 ~100 行 SUD；或验证 `zpoline` + 零页 `mmap`）。
  * 搭起 `-nostdlib` + `%gs` host TLS 的最小转译器，先跑通静态链接的 Linux `x86_64` `hello world`（覆盖 `uname`/`arch_prctl`/`write`/`exit_group`）。
* **Phase 2：攻克 Go 静态运行时与 `agy` CLI（达成目标一）**
  * 补齐 `clone`/`lwp`、`futex`/`umtx`、`epoll`/`kqueue`、`inotify`、Linux 信号帧与 `/proc/self/*`，先跑通一个独立的静态 Go 并发 HTTP/TLS 测试程序，再接入 `musl/antigravity --version` 与完整 `agy` CLI（配合 `GODEBUG=netdns=go` 与 `AGY_CLI_DISABLE_AUTO_UPDATE=1`）。
* **Phase 3：用户态 ELF 动态加载器**
  * 补充 `PT_INTERP` + Linux `auxv` 用户态加载逻辑与最小 `/compat/linux/lib64` glibc 运行时，验证动态链接版 `glibc/antigravity` 可跑通。
* **Phase 4：接入 Antigravity App SSH Host（达成目标二）**
  * 抓包/记录 macOS Antigravity App 连接 Linux SSH Host 时的初始探测脚本与 `~/.antigravity-hub-server/` 启动流程；为 SSH 会话配置兼容环境入口，使 `language_server_linux_x64`（hub 模式）在转译层下启动，并验证从 `language_server` 派生的 `git` / `make` / 内核测试子进程原生直通 DragonFly BSD 执行。

---

## 7. 本次调研产物索引

* 官方安装脚本与 SSH 文档：`install.sh`、`ssh.md`、`llms.txt`
* 版本 Manifest：`1.5.23` `linux_amd64.json` / `linux_amd64_musl.json`
* ELF 结构与符号转储：`glibc_ph.txt`、`musl_ph.txt`、`glibc_dynsym.txt`
* 自动化分析脚本与 Syscall 统计：`analyze_elf.py`、`inspect_syscalls.py`、`syscalls_report.txt`
