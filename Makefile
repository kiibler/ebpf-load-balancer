CC = clang
CFLAGS-BPF = -O2 -Wall -g --target=bpf -isystem ./include
CFLAGS-CLI = -lbpf -isystem ./include

vmlinux := include/vmlinux.h
$(vmlinux):
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $@

bpf-src := lb.bpf.c
bpf-bin := $(patsubst %.c,%.o,$(bpf-src))

$(bpf-bin): $(vmlinux) $(bpf-src)
	$(CC) $(CFLAGS-BPF) -c $(bpf-src) -o $(bpf-bin)

bpf-name := $(patsubst %.bpf.c,%,$(bpf-src))
skel: $(bpf-bin)
	bpftool gen skeleton $(bpf-bin) name $(bpf-name) > $(bpf-name).skel.h

cli := lb_cli.c
cli-bin := $(patsubst %.c,%,$(cli))
$(cli-bin): skel $(cli)
	$(CC) $(CFLAGS-CLI) -o $@ $(cli)

cli: $(cli-bin)

clean:
	find . -name "$(bpf-bin)" -delete
	find . -name "$(cli-bin)" -delete
	find . -name "$(bpf-name).skel.h" -delete
	rm -f $(vmlinux)

.PHONY: all bin clean cli skel
