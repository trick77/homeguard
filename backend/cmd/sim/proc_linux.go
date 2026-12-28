package main

import "syscall"

// childAttr puts homeguard in a group of its own, where a signal to the simulator's group does not reach it: stop ends
// it, after the traffic. A simulator that is killed takes it along: the kernel sends SIGTERM when the thread that started
// homeguard is gone.
func childAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGTERM}
}
