// Package sensor loads the nightjar BPF programs and streams decoded events.
package sensor

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -tags linux -target bpfel -type event nightjar ../../bpf/nightjar.bpf.c -- -I../../bpf -D__TARGET_ARCH_x86 -O2 -g -Wall -Werror
