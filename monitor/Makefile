SRC := main

log: load
	sudo rm /sys/fs/bpf/monitor_prog
	sudo bpftool prog tracelog

load: build
	sudo bpftool prog load $(SRC).bpf.o /sys/fs/bpf/monitor_prog autoattach

build: skel
	clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -c src/$(SRC).bpf.c -o $(SRC).bpf.o

skel:
	bpftool gen skeleton $(SRC).bpf.o > ../daemon/src/$(SRC).skel.h
