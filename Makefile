# motor-go — build (eBPF probes + Go binary). Requires clang with -target bpf support
# and bpftool (to generate vmlinux.h from the host BTF).
#
#   make            # generate vmlinux.h, compile bpf/*.c -> bpf/*.o, build ./px-motor
#   make ebpf       # only compile the eBPF probes
#   make clean      # remove binary + probes
.PHONY: all build ebpf test clean

BPF_CLANG ?= clang
BPFTOOL   ?= bpftool
VMLINUX   := bpf/vmlinux.h
OBJS      := bpf/probe.bpf.o bpf/net.bpf.o bpf/lsm.bpf.o

all: build

# 1. generate vmlinux.h from the host BTF (once)
$(VMLINUX):
	@test -r /sys/kernel/btf/vmlinux || { echo "error: /sys/kernel/btf/vmlinux not readable (needs BTF kernel)"; exit 1; }
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

# 2. compile each eBPF probe (the .c files live in bpf/ so they do NOT break `go build`)
bpf/%.bpf.o: bpf/%.bpf.c $(VMLINUX)
	$(BPF_CLANG) -O2 -g -target bpf -D__TARGET_ARCH_x86 -c $< -o $@

ebpf: $(OBJS)

# 3. build the static Go binary (embeds the .o via go:embed)
build: $(OBJS)
	CGO_ENABLED=0 go build -o px-motor .

# unit tests need the .o files present (go:embed), so build the probes first
test: $(OBJS)
	go test ./...

clean:
	rm -f px-motor $(OBJS)
