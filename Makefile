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
FREESTAND_CFLAGS= -O2 -Wall -Wextra -Werror -ffreestanding -fno-stack-protector -mno-sse -mno-sse2 \
		$(SUD_INC)

all: runtime tests

runtime: $(ROOT)/build/compat-linux

$(ROOT)/build/translator.o: $(ROOT)/runtime/translator.c $(ROOT)/runtime/dfly_syscall.h $(SUD_DEP)
	mkdir -p $(ROOT)/build
	$(CC) $(FREESTAND_CFLAGS) -c $(ROOT)/runtime/translator.c -o $@

$(ROOT)/build/trampoline.o: $(ROOT)/runtime/trampoline.S
	mkdir -p $(ROOT)/build
	$(CC) -c $(ROOT)/runtime/trampoline.S -o $@

$(ROOT)/build/compat-linux: $(ROOT)/runtime/compat_linux.c $(ROOT)/build/translator.o $(ROOT)/build/trampoline.o $(ROOT)/runtime/dfly_syscall.h $(SUD_DEP)
	mkdir -p $(ROOT)/build
	$(CC) $(CFLAGS) -static -Wl,-Ttext-segment=0x40000000 \
		$(ROOT)/runtime/compat_linux.c \
		$(ROOT)/build/translator.o \
		$(ROOT)/build/trampoline.o \
		-o $@

install: runtime
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 755 $(ROOT)/build/compat-linux $(DESTDIR)$(PREFIX)/bin/compat-linux

tests: $(ROOT)/build/test_sud $(ROOT)/build/linux_hello $(ROOT)/build/linux_fs_test $(ROOT)/build/linux_net_test $(ROOT)/build/linux_proc_test $(ROOT)/build/linux_sig_test

$(ROOT)/build/test_sud: $(ROOT)/tests/test_sud.c $(ROOT)/runtime/dfly_syscall.h $(SUD_DEP)
	mkdir -p $(ROOT)/build
	$(CC) $(CFLAGS) $(ROOT)/tests/test_sud.c -o $@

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

test: runtime tests
	$(ROOT)/build/test_sud
	COMPAT_LINUX_TRACE=1 $(ROOT)/build/compat-linux $(ROOT)/build/linux_hello

vkernel-test: runtime tests
	python3 $(ROOT)/tests/run_vkernel_test.py

vkernel-agy-test: runtime tests
	python3 $(ROOT)/tests/run_vkernel_test.py --agy

vkernel-agy-glibc-test: runtime tests
	python3 $(ROOT)/tests/run_vkernel_test.py --agy-glibc

clean:
	rm -rf $(ROOT)/build/*.o $(ROOT)/build/compat-linux $(ROOT)/build/test_sud $(ROOT)/build/linux_hello $(ROOT)/build/linux_fs_test $(ROOT)/build/linux_net_test $(ROOT)/build/linux_proc_test $(ROOT)/build/linux_sig_test $(ROOT)/build/xchg* $(ROOT)/build/vkernel.pid
