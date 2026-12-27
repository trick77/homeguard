//go:build !linux

package main

import "syscall"

// childAttr is there to compile: the simulator runs on Linux only.
func childAttr() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setpgid: true} }
