ACLOCAL_AMFLAGS = -I m4
AM_CPPFLAGS = -I$(builddir)/build $(LIBBPF_CFLAGS)
AM_CFLAGS = -Wall -Wextra

bin_PROGRAMS = mem_collect
mem_collect_SOURCES = src/mem_collect.c src/metrics.c src/metrics.h src/mem_trace.h src/trace.c src/trace.h
mem_collect_LDADD = $(LIBBPF_LIBS)

EXTRA_DIST = autogen.sh memory_diagnostics.html src/mem_trace.bpf.c src/vmlinux.fallback.h
BUILT_SOURCES = build/mem_trace.skel.h
CLEANFILES = build/vmlinux.h build/mem_trace.bpf.o build/mem_trace.skel.h
BPFCFLAGS = -O2 -g -Wall -target $(BPF_TARGET) -mcpu=v1

if USE_VMLINUX_BTF
build/vmlinux.h: Makefile
	$(AM_V_GEN)$(MKDIR_P) build && \
		"$(BPFTOOL)" btf dump file "$(VMLINUX_BTF)" format c > $@.tmp && mv $@.tmp $@
else
build/vmlinux.h: $(srcdir)/src/vmlinux.fallback.h Makefile
	$(AM_V_GEN)$(MKDIR_P) build && cp "$(srcdir)/src/vmlinux.fallback.h" $@
endif

build/mem_trace.bpf.o: $(srcdir)/src/mem_trace.bpf.c $(srcdir)/src/mem_trace.h build/vmlinux.h
	$(AM_V_GEN)"$(CLANG)" $(BPFCFLAGS) $(LIBBPF_CFLAGS) -isystem build -c "$(srcdir)/src/mem_trace.bpf.c" -o $@

build/mem_trace.skel.h: build/mem_trace.bpf.o Makefile
	$(AM_V_GEN)"$(BPFTOOL)" gen skeleton $< name mem_trace > $@.tmp && mv $@.tmp $@

src/trace.$(OBJEXT): build/mem_trace.skel.h

.PHONY: envcheck
envcheck: all
	@"$(CLANG)" --version | sed -n '1p'
	@"$(BPFTOOL)" version
	@printf 'BPF target: %s\nKernel BTF: %s\n' "$(BPF_TARGET)" "$(VMLINUX_BTF)"
