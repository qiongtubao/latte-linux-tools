AM_CPPFLAGS = -I$(builddir)/build $(LIBBPF_CFLAGS)
AM_CFLAGS = -Wall -Wextra
BPF_CFLAGS = -O2 -g -Wall -Wextra -target bpf -isystem $(builddir)/build $(LIBBPF_CFLAGS)
bin_PROGRAMS = net_stats netns_stats
net_stats_SOURCES = src/net_stats.c src/net_probe.c src/net_stats.h src/net_probe.h \
	src/net_counters.c src/net_counters.h src/pid_stats.c src/pid_stats.h
net_stats_LDADD = $(LIBBPF_LIBS)
netns_stats_SOURCES = src/netns_stats.c

EXTRA_DIST = autogen.sh net_diagnostics.html src/net_stats.bpf.c src/pid_stats.bpf.c
BUILT_SOURCES = build/net_stats.skel.h build/pid_stats.skel.h
CLEANFILES = build/vmlinux.h build/vmlinux.h.tmp $(BUILT_SOURCES) \
	$(BUILT_SOURCES:.skel.h=.bpf.o) $(BUILT_SOURCES:%=%.tmp)

.DELETE_ON_ERROR:

build/vmlinux.h: $(VMLINUX_BTF)
	$(MKDIR_P) build
	$(BPFTOOL) btf dump file "$(VMLINUX_BTF)" format c > $@.tmp
	mv $@.tmp $@

build/net_stats.bpf.o: $(srcdir)/src/net_stats.bpf.c $(srcdir)/src/net_stats.h build/vmlinux.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

build/pid_stats.bpf.o: $(srcdir)/src/pid_stats.bpf.c $(srcdir)/src/pid_stats.h build/vmlinux.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

build/net_stats.skel.h: build/net_stats.bpf.o
	$(BPFTOOL) gen skeleton $< > $@.tmp
	mv $@.tmp $@

build/pid_stats.skel.h: build/pid_stats.bpf.o
	$(BPFTOOL) gen skeleton $< > $@.tmp
	mv $@.tmp $@

src/net_probe.$(OBJEXT): build/net_stats.skel.h
src/pid_stats.$(OBJEXT): build/pid_stats.skel.h
