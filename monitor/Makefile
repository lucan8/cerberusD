TARGET_NAME := main
SRC_DIR     := src
BUILD_DIR   := build
DAEMON_INC  := ../daemon/src

VMLINUX_BTF := /sys/kernel/btf/vmlinux
VMLINUX_H := vmlinux.h

CLANG       := clang
BPFTOOL     := bpftool

ARCH := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')

BPF_CFLAGS := -O2 -g -target bpf -D__TARGET_ARCH_x86 \
              -I$(CURDIR) \
              -I$(CURDIR)/../util \
              -I/usr/include/$(shell uname -m)-linux-gnu


BPF_SRC  := $(SRC_DIR)/$(TARGET_NAME).bpf.c
BPF_OBJ  := $(BUILD_DIR)/$(TARGET_NAME).bpf.o
SKEL_H   := $(DAEMON_INC)/$(TARGET_NAME).skel.h

.PHONY: all build skel load log clean format

all: skel  build

build: skel

skel: $(SKEL_H)

$(SKEL_H): $(BPF_OBJ)
	@mkdir -p $(DAEMON_INC)
	$(BPFTOOL) gen skeleton $< > $@
	@echo "Skeleton generated: $@"

$(BPF_OBJ): $(BPF_SRC) vmlinux
	@ls -lh vmlinux.h || echo "VMLINUX.H NOT FOUND"
	@grep "__u64" vmlinux.h | head -n 1 || echo "__u64 NOT DEFINED IN VMLINUX.H"
	@mkdir -p $(BUILD_DIR)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@
	@echo "BPF Object built: $@"

vmlinux:
	@echo "Generating $(VMLINUX_H)..."
	$(BPFTOOL) btf dump file $(VMLINUX_BTF) format c > $(VMLINUX_H)

log:
	@echo "Starting BPF tracelog (Ctrl+C to stop)..."
	sudo $(BPFTOOL) prog tracelog
	
load: build
	@sudo rm -f /sys/fs/bpf/monitor_prog
	sudo $(BPFTOOL) prog load $(BPF_OBJ) /sys/fs/bpf/monitor_prog autoattach
	@echo "Program loaded to /sys/fs/bpf/monitor_prog"

clean:
	rm -f $(BPF_OBJ)
	@echo "Cleaned BPF artifacts."

format:
	find . -iname "*.hpp" -o -iname "*.cpp" -o -iname "*.h" -o -iname "*.c" | xargs clang-format -i

check-format:
	find . -iname "*.hpp" -o -iname "*.cpp" -o -iname "*.h" -o -iname "*.c" | xargs clang-format --dry-run --Werror -i

tidy:
	find . \( -iname "*.cpp" -o -iname "*.hpp" \) -print0 | xargs -0 -r clang-tidy -p build -fix

test:
	echo "TODO"
