SRC := main
# Path to the system BTF data
VMLINUX_BTF := /sys/kernel/btf/vmlinux
VMLINUX_H := vmlinux.h

# Tools
BPFTOOL ?= bpftool

log: load
	sudo bpftool prog tracelog

load: skel
	rm -f /sys/fs/bpf/monitor_prog
	sudo bpftool prog load $(SRC).bpf.o /sys/fs/bpf/monitor_prog autoattach

skel: build
	bpftool gen skeleton $(SRC).bpf.o > ../daemon/src/$(SRC).skel.h

build:
	@echo "Generating $(VMLINUX_H) from $(VMLINUX_BTF)..."
	$(BPFTOOL) btf dump file $(VMLINUX_BTF) format c > $(VMLINUX_H)
	clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -c src/$(SRC).bpf.c -o $(SRC).bpf.o
