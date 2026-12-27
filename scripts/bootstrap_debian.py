#!/usr/bin/env python3
import hashlib
import lzma
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

MIRROR = "https://deb.debian.org/debian"
SUITE = "bookworm"
CACERT = "/etc/ssl/cert.pem"
CACHE_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "build",
    "debian-cache",
)

SEED_PACKAGES = [
    "base-files",
    "base-passwd",
    "bash",
    "dash",
    "coreutils",
    "libc6",
    "libc-bin",
    "libgcc-s1",
    "libstdc++6",
    "zlib1g",
    "gzip",
    "tar",
    "grep",
    "sed",
    "mawk",
    "findutils",
    "diffutils",
    "debianutils",
    "ncurses-base",
    "ncurses-bin",
    "libtinfo6",
    "libssl3",
    "openssl",
    "ca-certificates",
    "procps",
    "dpkg",
    "util-linux",
    "bsdutils",
    "file",
]

TOOLCHAIN_PACKAGES = [
    "binutils",
    "gcc",
    "g++",
    "libc6-dev",
    "make",
    "cmake",
    "git",
    "python3",
    "python3-venv",
    "python3-pip",
    "apt",
    "debian-archive-keyring",
    "gpgv",
    "debootstrap",
    "wget",
    "xz-utils",
    "bzip2",
    "zstd",
    "patch",
    "fakeroot",
]

USRMERGE_DIRS = ("bin", "sbin", "lib", "lib64")


def curl_download(url, dest):
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    tmp = dest + ".part"
    cmd = [
        "curl",
        "--cacert",
        CACERT,
        "-fsSL",
        "--retry",
        "3",
        "--retry-delay",
        "1",
        "-o",
        tmp,
        url,
    ]
    subprocess.run(cmd, check=True)
    os.replace(tmp, dest)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def parse_packages(raw_bytes):
    text = raw_bytes.decode("utf-8", errors="replace")
    pkgs = {}
    provides = {}
    for block in text.split("\n\n"):
        block = block.strip()
        if not block:
            continue
        meta = {}
        cur_k = None
        for line in block.splitlines():
            if line.startswith((" ", "\t")) and cur_k is not None:
                meta[cur_k] = meta[cur_k] + "\n" + line
            elif ":" in line:
                k, v = line.split(":", 1)
                cur_k = k.strip()
                meta[cur_k] = v.strip()
        name = meta.get("Package")
        if not name:
            continue
        pkgs[name] = meta
        prov = meta.get("Provides", "")
        for item in prov.split(","):
            pname = item.strip().split(" ", 1)[0].split(":", 1)[0]
            if pname:
                provides.setdefault(pname, []).append(name)
    return pkgs, provides


def split_dep_names(dep_str):
    if not dep_str:
        return []
    out = []
    for clause in dep_str.split(","):
        clause = clause.strip()
        if not clause:
            continue
        alts = []
        for alt in clause.split("|"):
            pkg = re.split(r"[\s(:]", alt.strip(), maxsplit=1)[0]
            if pkg:
                alts.append(pkg)
        if alts:
            out.append(alts)
    return out


def resolve_deps(seeds, pkgs, provides):
    resolved = []
    seen = set()
    queue = list(seeds)
    while queue:
        pkg = queue.pop(0)
        if pkg in seen:
            continue
        if pkg not in pkgs:
            cands = provides.get(pkg, [])
            picked = next((c for c in cands if c in pkgs), None)
            if picked is None:
                print(f"[bootstrap] warning: virtual/missing dep skipped: {pkg}")
                continue
            pkg = picked
            if pkg in seen:
                continue
        seen.add(pkg)
        meta = pkgs[pkg]
        resolved.append(pkg)
        for field in ("Pre-Depends", "Depends"):
            for alts in split_dep_names(meta.get(field, "")):
                chosen = None
                for a in alts:
                    if a in seen or a in pkgs:
                        chosen = a
                        break
                if chosen is None:
                    for a in alts:
                        if a in provides:
                            chosen = a
                            break
                if chosen is not None and chosen not in seen:
                    queue.append(chosen)
    return resolved


def normalize_rel_path(p):
    p = p.lstrip("./")
    if not p or p == ".":
        return ""
    for d in USRMERGE_DIRS:
        if p == d:
            return "usr/" + d
        if p.startswith(d + "/"):
            return "usr/" + p
    return p


def rewrite_abs_symlink(target_root, dst_path, linkname):
    if not linkname.startswith("/"):
        return linkname
    norm_tgt = normalize_rel_path(linkname.lstrip("/"))
    abs_tgt = os.path.join(target_root, norm_tgt)
    return os.path.relpath(abs_tgt, os.path.dirname(dst_path))


def prepare_skeleton(target):
    dirs = [
        "usr/bin",
        "usr/sbin",
        "usr/lib",
        "usr/lib/x86_64-linux-gnu",
        "usr/lib64",
        "usr/share",
        "etc/ssl/certs",
        "var/lib/dpkg/info",
        "var/lib/dpkg/updates",
        "var/lib/dpkg/triggers",
        "var/lib/apt/lists/partial",
        "var/cache/apt/archives/partial",
        "var/log/apt",
        "etc/apt/sources.list.d",
        "tmp",
        "proc",
        "dev",
        "sys",
        "run",
        "home",
        "root",
    ]
    for d in dirs:
        os.makedirs(os.path.join(target, d), exist_ok=True)
    os.chmod(os.path.join(target, "tmp"), 0o1777)

    for d in USRMERGE_DIRS:
        lp = os.path.join(target, d)
        want = "usr/" + d
        if os.path.islink(lp):
            if os.readlink(lp) != want:
                os.unlink(lp)
                os.symlink(want, lp)
        elif not os.path.exists(lp):
            os.symlink(want, lp)


def extract_deb(deb_path, target_root):
    with tempfile.TemporaryDirectory(prefix="deb_unpack_") as tmpd:
        subprocess.run(["ar", "x", deb_path], cwd=tmpd, check=True)
        data_tar = next(
            (f for f in os.listdir(tmpd) if f.startswith("data.tar")),
            None,
        )
        if data_tar is None:
            raise RuntimeError(f"No data.tar in {deb_path}")
        tar_path = os.path.join(tmpd, data_tar)
        if data_tar.endswith(".zst"):
            plain = os.path.join(tmpd, "data.tar")
            subprocess.run(["zstd", "-d", "-q", "-f", tar_path, "-o", plain], check=True)
            tar_path = plain

        with tarfile.open(tar_path, "r:*") as tf:
            for m in tf.getmembers():
                norm = normalize_rel_path(m.name)
                if not norm:
                    continue
                dst = os.path.join(target_root, norm)
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                if m.isdir():
                    if os.path.islink(dst):
                        continue
                    os.makedirs(dst, exist_ok=True)
                elif m.issym():
                    if os.path.lexists(dst):
                        if os.path.isdir(dst) and not os.path.islink(dst):
                            shutil.rmtree(dst)
                        else:
                            os.unlink(dst)
                    rel = rewrite_abs_symlink(target_root, dst, m.linkname)
                    os.symlink(rel, dst)
                elif m.islnk():
                    ltgt = normalize_rel_path(m.linkname)
                    if not ltgt:
                        continue
                    src = os.path.join(target_root, ltgt)
                    if os.path.lexists(dst):
                        os.unlink(dst)
                    if os.path.exists(src):
                        os.link(src, dst)
                elif m.isfile():
                    if os.path.lexists(dst):
                        os.unlink(dst)
                    with tf.extractfile(m) as src_f, open(dst, "wb") as dst_f:
                        shutil.copyfileobj(src_f, dst_f)
                    os.chmod(dst, m.mode & 0o777)


def main():
    args = sys.argv[1:]
    with_toolchain = False
    pos_args = []
    for a in args:
        if a == "--toolchain":
            with_toolchain = True
        else:
            pos_args.append(a)
    target = pos_args[0] if pos_args else "/compat/linux"
    seeds = SEED_PACKAGES + (TOOLCHAIN_PACKAGES if with_toolchain else [])
    os.makedirs(CACHE_DIR, exist_ok=True)
    pkg_idx_xz = os.path.join(CACHE_DIR, f"{SUITE}-main-amd64-Packages.xz")
    if not os.path.exists(pkg_idx_xz):
        print(f"[bootstrap] downloading {SUITE} Packages.xz ...")
        curl_download(
            f"{MIRROR}/dists/{SUITE}/main/binary-amd64/Packages.xz",
            pkg_idx_xz,
        )

    with lzma.open(pkg_idx_xz, "rb") as f:
        pkgs, provides = parse_packages(f.read())
    print(f"[bootstrap] parsed {len(pkgs)} packages from Debian {SUITE}")

    order = resolve_deps(seeds, pkgs, provides)
    print(f"[bootstrap] resolved {len(order)} packages: {' '.join(order)}")

    prepare_skeleton(target)

    status_entries = []
    for i, name in enumerate(order, 1):
        meta = pkgs[name]
        rel_fn = meta["Filename"]
        want_sha = meta["SHA256"]
        deb_local = os.path.join(CACHE_DIR, os.path.basename(rel_fn))
        need_dl = True
        if os.path.exists(deb_local):
            if sha256_file(deb_local) == want_sha:
                need_dl = False
        if need_dl:
            print(f"[bootstrap] [{i}/{len(order)}] fetching {os.path.basename(rel_fn)}")
            curl_download(f"{MIRROR}/{rel_fn}", deb_local)
            got_sha = sha256_file(deb_local)
            if got_sha != want_sha:
                raise RuntimeError(
                    f"SHA256 mismatch for {deb_local}: got {got_sha} want {want_sha}"
                )
        extract_deb(deb_local, target)

        entry_lines = [
            f"Package: {name}",
            "Status: install ok installed",
            f"Priority: {meta.get('Priority', 'optional')}",
            f"Section: {meta.get('Section', 'misc')}",
            f"Installed-Size: {meta.get('Installed-Size', '100')}",
            f"Maintainer: {meta.get('Maintainer', 'Debian')}",
            f"Architecture: {meta.get('Architecture', 'amd64')}",
            f"Version: {meta.get('Version', '0')}",
        ]
        for field in ("Multi-Arch", "Pre-Depends", "Depends", "Provides",
                      "Replaces", "Breaks", "Conflicts", "Description"):
            if field in meta:
                entry_lines.append(f"{field}: {meta[field]}")
        status_entries.append("\n".join(entry_lines))

    # Fix postinst alternatives/essential links
    awk_p = os.path.join(target, "usr/bin/awk")
    mawk_p = os.path.join(target, "usr/bin/mawk")
    if not os.path.lexists(awk_p) and os.path.exists(mawk_p):
        os.symlink("mawk", awk_p)

    sh_p = os.path.join(target, "usr/bin/sh")
    dash_p = os.path.join(target, "usr/bin/dash")
    if not os.path.lexists(sh_p) and os.path.exists(dash_p):
        os.symlink("dash", sh_p)

    cc_p = os.path.join(target, "usr/bin/cc")
    gcc_p = os.path.join(target, "usr/bin/gcc")
    if not os.path.lexists(cc_p) and os.path.exists(gcc_p):
        os.symlink("gcc", cc_p)

    cxx_p = os.path.join(target, "usr/bin/c++")
    gxx_p = os.path.join(target, "usr/bin/g++")
    if not os.path.lexists(cxx_p) and os.path.exists(gxx_p):
        os.symlink("g++", cxx_p)

    fr_p = os.path.join(target, "usr/bin/fakeroot")
    fr_tcp = os.path.join(target, "usr/bin/fakeroot-tcp")
    if not os.path.lexists(fr_p) and os.path.exists(fr_tcp):
        os.symlink("fakeroot-tcp", fr_p)

    fd_p = os.path.join(target, "usr/bin/faked")
    fd_tcp = os.path.join(target, "usr/bin/faked-tcp")
    if not os.path.lexists(fd_p) and os.path.exists(fd_tcp):
        os.symlink("faked-tcp", fd_p)

    # GCC searches <prefix>/x86_64-linux-gnu/bin/ before PATH for as/ld.
    as_gnu = os.path.join(target, "usr/bin/x86_64-linux-gnu-as")
    ld_gnu = os.path.join(target, "usr/bin/x86_64-linux-gnu-ld")
    if os.path.exists(as_gnu) or os.path.exists(ld_gnu):
        tu_bin = os.path.join(target, "usr/x86_64-linux-gnu/bin")
        os.makedirs(tu_bin, exist_ok=True)
        for tool in ("as", "ld", "ld.bfd", "ar", "nm", "objcopy", "objdump",
                     "ranlib", "strip"):
            src_tool = os.path.join(target, "usr/bin", f"x86_64-linux-gnu-{tool}")
            dst_tool = os.path.join(tu_bin, tool)
            if os.path.exists(src_tool) and not os.path.lexists(dst_tool):
                os.symlink(f"../../bin/x86_64-linux-gnu-{tool}", dst_tool)

    # Second pass: verify zero absolute symlinks remain
    fixed_links = 0
    for cur_dir, _, files in os.walk(target):
        for fn in files:
            fp = os.path.join(cur_dir, fn)
            if os.path.islink(fp):
                tgt = os.readlink(fp)
                if tgt.startswith("/"):
                    rel = rewrite_abs_symlink(target, fp, tgt)
                    os.unlink(fp)
                    os.symlink(rel, fp)
                    fixed_links += 1

    # Config files
    with open(os.path.join(target, "etc/nsswitch.conf"), "w") as f:
        f.write("passwd:         files\ngroup:          files\nshadow:         files\nhosts:          files dns\n")
    host_conf = os.path.join(target, "etc/host.conf")
    if not os.path.exists(host_conf):
        with open(host_conf, "w") as f:
            f.write("multi on\n")
    with open(os.path.join(target, "etc/ld.so.conf"), "w") as f:
        f.write("/lib/x86_64-linux-gnu\n/usr/lib/x86_64-linux-gnu\n")
    if os.path.exists(CACERT):
        shutil.copy2(CACERT, os.path.join(target, "etc/ssl/certs/ca-certificates.crt"))
    cert_pem = os.path.join(target, "etc/ssl/cert.pem")
    if not os.path.lexists(cert_pem):
        os.symlink("certs/ca-certificates.crt", cert_pem)

    sources_list = os.path.join(target, "etc/apt/sources.list")
    if not os.path.exists(sources_list):
        with open(sources_list, "w") as f:
            f.write("deb https://deb.debian.org/debian bookworm main\n")

    dpkg_status = os.path.join(target, "var/lib/dpkg/status")
    with open(dpkg_status, "w") as f:
        f.write("\n\n".join(status_entries) + "\n")
    open(os.path.join(target, "var/lib/dpkg/available"), "a").close()

    print(f"[bootstrap] COMPLETE: {len(order)} packages installed to {target}, fixed_links={fixed_links}")


if __name__ == "__main__":
    main()
