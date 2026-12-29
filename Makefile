ROOT:=		$(.CURDIR)
PREFIX?=	/usr/local

.if defined(SYSDIR) && exists($(SYSDIR)/sys/sud.h)
SUD_INC=	-I$(SYSDIR)
SUD_DEP=	$(SYSDIR)/sys/sud.h
.elif exists(/usr/src/sys/sys/sud.h)
SUD_INC=	-I/usr/src/sys
SUD_DEP=	/usr/src/sys/sys/sud.h
.elif exists($(HOME)/src/DragonFlyBSD/sys/sys/sud.h)
SUD_INC=	-I$(HOME)/src/DragonFlyBSD/sys
SUD_DEP=	$(HOME)/src/DragonFlyBSD/sys/sys/sud.h
.else
SUD_INC=
SUD_DEP=
.endif

CC?=		cc
CFLAGS=		-O2 -Wall -Wextra -Werror $(SUD_INC)
FREESTAND_CFLAGS= -O2 -Wall -Wextra -Werror -ffreestanding -fno-stack-protector -mno-sse -mno-sse2 -mno-red-zone -fPIE \
		$(SUD_INC)

TR_HDRS=	$(ROOT)/runtime/dfly_syscall.h $(ROOT)/runtime/linux_abi.h $(ROOT)/runtime/translator.h $(SUD_DEP)
TR_SRCS=	tr_util tr_fs tr_procfs tr_fd tr_proc tr_net tr_sig tr_ipc tr_dispatch
TR_OBJS=	$(TR_SRCS:%=$(ROOT)/build/%.o)

all: runtime tests

runtime: $(ROOT)/build/compat-linux $(ROOT)/build/compat-linux-wayland-proxy

.for _m in $(TR_SRCS)
$(ROOT)/build/$(_m).o: $(ROOT)/runtime/$(_m).c $(TR_HDRS)
	mkdir -p $(ROOT)/build
	$(CC) $(FREESTAND_CFLAGS) -c $(ROOT)/runtime/$(_m).c -o $@
.endfor

$(ROOT)/build/trampoline.o: $(ROOT)/runtime/trampoline.S
	mkdir -p $(ROOT)/build
	$(CC) -c $(ROOT)/runtime/trampoline.S -o $@

$(ROOT)/build/vdso.so: $(ROOT)/runtime/vdso.c $(ROOT)/runtime/vdso.lds $(ROOT)/runtime/vdso.ver $(ROOT)/runtime/dfly_syscall.h
	mkdir -p $(ROOT)/build
	$(CC) $(FREESTAND_CFLAGS) -fPIC -fvisibility=hidden -shared -nostdlib \
		-Wl,--hash-style=both -Wl,-soname=linux-vdso.so.1 \
		-Wl,--version-script=$(ROOT)/runtime/vdso.ver \
		-Wl,-T,$(ROOT)/runtime/vdso.lds \
		-Wl,-z,max-page-size=4096 -Wl,--build-id=none \
		$(ROOT)/runtime/vdso.c -o $@

$(ROOT)/build/vdso_blob.o: $(ROOT)/runtime/vdso_blob.S $(ROOT)/build/vdso.so
	mkdir -p $(ROOT)/build
	$(CC) -Wa,-I$(ROOT) -c $(ROOT)/runtime/vdso_blob.S -o $@

$(ROOT)/build/compat-linux: $(ROOT)/runtime/compat_linux.c $(TR_OBJS) $(ROOT)/build/trampoline.o $(ROOT)/build/vdso_blob.o $(TR_HDRS)
	mkdir -p $(ROOT)/build
	$(CC) $(CFLAGS) -fPIE -pie -Wl,-Ttext-segment=0x700000000000 \
		$(ROOT)/runtime/compat_linux.c \
		$(TR_OBJS) \
		$(ROOT)/build/trampoline.o \
		$(ROOT)/build/vdso_blob.o \
		-o $@

$(ROOT)/build/compat-linux-wayland-proxy: $(ROOT)/tools/compat-linux-wayland-proxy.c
	mkdir -p $(ROOT)/build
	$(CC) $(CFLAGS) $(ROOT)/tools/compat-linux-wayland-proxy.c -o $@

install: runtime
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 755 $(ROOT)/build/compat-linux $(DESTDIR)$(PREFIX)/bin/compat-linux
	install -m 755 $(ROOT)/build/compat-linux-wayland-proxy $(DESTDIR)$(PREFIX)/bin/compat-linux-wayland-proxy

tests: $(ROOT)/build/test_sud $(ROOT)/build/linux_hello $(ROOT)/build/linux_fs_test $(ROOT)/build/linux_net_test $(ROOT)/build/linux_proc_test $(ROOT)/build/linux_sig_test $(ROOT)/build/linux_gs_test

$(ROOT)/build/test_sud: $(ROOT)/tests/test_sud.c $(ROOT)/runtime/dfly_syscall.h $(SUD_DEP)
	mkdir -p $(ROOT)/build
	$(CC) $(CFLAGS) -pthread $(ROOT)/tests/test_sud.c -o $@

$(ROOT)/build/linux_hello: $(ROOT)/tests/linux_hello.S
	mkdir -p $(ROOT)/build
	$(CC) -nostdlib -static -Wl,-Ttext=0x400000 $(ROOT)/tests/linux_hello.S -o $@

$(ROOT)/build/linux_fs_test: $(ROOT)/tests/linux_fs_test.c
	mkdir -p $(ROOT)/build
	$(CC) $(FREESTAND_CFLAGS) -nostdlib -static -Wl,-Ttext=0x400000 $(ROOT)/tests/linux_fs_test.c -o $@

$(ROOT)/build/linux_net_test: $(ROOT)/tests/linux_net_test.c
	mkdir -p $(ROOT)/build
	$(CC) $(FREESTAND_CFLAGS) -nostdlib -static -Wl,-Ttext=0x400000 $(ROOT)/tests/linux_net_test.c -o $@

$(ROOT)/build/linux_proc_test: $(ROOT)/tests/linux_proc_test.c
	mkdir -p $(ROOT)/build
	$(CC) $(FREESTAND_CFLAGS) -nostdlib -static -Wl,-Ttext=0x400000 $(ROOT)/tests/linux_proc_test.c -o $@

$(ROOT)/build/linux_sig_test: $(ROOT)/tests/linux_sig_test.c
	mkdir -p $(ROOT)/build
	$(CC) $(FREESTAND_CFLAGS) -nostdlib -static -Wl,-Ttext=0x400000 $(ROOT)/tests/linux_sig_test.c -o $@

$(ROOT)/build/linux_gs_test: $(ROOT)/tests/linux_gs_test.c
	mkdir -p $(ROOT)/build
	$(CC) $(FREESTAND_CFLAGS) -nostdlib -static -Wl,-Ttext=0x400000 $(ROOT)/tests/linux_gs_test.c -o $@

test: runtime tests
	$(ROOT)/build/test_sud
	env -i $(ROOT)/build/compat-linux $(ROOT)/build/linux_hello
	env -i $(ROOT)/build/compat-linux $(ROOT)/build/linux_fs_test
	env -i $(ROOT)/build/compat-linux $(ROOT)/build/linux_net_test
	env -i $(ROOT)/build/compat-linux $(ROOT)/build/linux_sig_test
	env -i $(ROOT)/build/compat-linux $(ROOT)/build/linux_gs_test
	@if [ -d "$(ROOT)/build/toolchain-root" ]; then \
		$(ROOT)/scripts/compat-linux-toolchain-test $(ROOT)/build/toolchain-root; \
	fi

vkernel-test: runtime tests
	python3 $(ROOT)/tests/run_vkernel_test.py

vkernel-agy-test: runtime tests
	python3 $(ROOT)/tests/run_vkernel_test.py --agy

vkernel-agy-glibc-test: runtime tests
	python3 $(ROOT)/tests/run_vkernel_test.py --agy-glibc

clean:
	rm -rf $(ROOT)/build/*.o $(ROOT)/build/vdso.so $(ROOT)/build/compat-linux $(ROOT)/build/compat-linux-wayland-proxy $(ROOT)/build/test_sud $(ROOT)/build/linux_hello $(ROOT)/build/linux_fs_test $(ROOT)/build/linux_net_test $(ROOT)/build/linux_proc_test $(ROOT)/build/linux_sig_test $(ROOT)/build/linux_gs_test $(ROOT)/build/xchg* $(ROOT)/build/vkernel.pid
