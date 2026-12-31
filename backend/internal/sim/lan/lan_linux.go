package lan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"
)

const (
	// device is the interface of the LAN. A dummy one is NOARP: the kernel resolves nobody on it. Entries set as
	// permanent keep that state all the same, so the product's reader, which skips NOARP entries, finds them.
	device = Interface

	// killDelay is how long the child gets to stop after the context ended. More than the simulator gives homeguard.
	killDelay = 30 * time.Second
)

// Available reports why this host cannot run the simulated LAN, nil when it can.
func Available() error {
	path, err := exec.LookPath("ip")
	if err != nil {
		return fmt.Errorf("the simulated network needs ip of iproute2: %w", err)
	}
	// Not just any child: some hosts allow the namespace but no change in it (AppArmor on Ubuntu). It ends with the
	// process, the interface with it.
	args := []string{"link", "add", device, "type", "dummy"}
	cmd := exec.CommandContext(context.Background(), path, args...) //nolint:gosec // ip from the PATH, fixed arguments
	cmd.SysProcAttr = namespaceAttr()
	if err := runIP(cmd); err != nil {
		return fmt.Errorf("this host does not let a user set up a network namespace "+
			"(see sysctl user.max_user_namespaces, kernel.unprivileged_userns_clone, "+
			"kernel.apparmor_restrict_unprivileged_userns): %w", err)
	}
	cmd = exec.CommandContext(context.Background(), path, "-batch", "-") //nolint:gosec // as above
	cmd.SysProcAttr = namespaceAttr()
	return probeIPv6(cmd)
}

// probeIPv6 lets cmd, an ip that reads commands, give an interface an IPv6 address, which a kernel with IPv6 switched
// off refuses. The interface is new: the switch is per interface too.
func probeIPv6(cmd *exec.Cmd) error {
	cmd.Stdin = strings.NewReader("link add " + device + " type dummy\n" +
		addrCommand(netip.MustParsePrefix("fd00::1/64")) + "\n")
	if err := runIP(cmd); err != nil {
		return fmt.Errorf("the simulated LAN needs IPv6, this kernel has it switched off "+
			"(see sysctl net.ipv6.conf.default.disable_ipv6, kernel parameter ipv6.disable): %w", err)
	}
	return nil
}

// namespaceAttr starts a process in a new user and network namespace, where the caller is root. Setgroups stays
// denied, or the kernel would refuse the group mapping.
func namespaceAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Geteuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getegid(), Size: 1}},
		Pdeathsig:   syscall.SIGKILL,
	}
}

// Reexec runs this program again in a new user and network namespace and waits for it. args are its arguments without
// the program's name, env its whole environment but for the mark Inside looks for. It has this process's stdin, stdout
// and stderr, and files as descriptors 3 and up; the caller still closes its own.
//
// The end of ctx is the shutdown signal: Reexec handles none itself, so the caller's signals have to end ctx. The child
// then gets SIGTERM, once, and is killed if that does not end it. It is in a process group of its own, where Ctrl-C
// does not reach it directly; so it cannot read from the terminal.
//
// The exit code of a child that a signal ended is 128 and the signal, as in a shell. err is about a child that did not
// run.
func Reexec(ctx context.Context, args, env []string, files []*os.File) (exitCode int, err error) {
	// The end of ctx is handled below: exec would kill the child at once.
	cmd := exec.CommandContext(context.WithoutCancel(ctx), "/proc/self/exe", args...) //nolint:gosec // this very program
	cmd.Args[0] = os.Args[0]
	cmd.Env = append(slices.Clone(env), insideEnv+"=1")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.ExtraFiles = files
	cmd.SysProcAttr = namespaceAttr()
	cmd.SysProcAttr.Setpgid = true

	// The kernel takes the end of the thread that started the child for the end of this process, so it has to stay.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := cmd.Start(); err != nil {
		return 0, fmt.Errorf("start in a new network namespace: %w", err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()

	select {
	case err := <-exited:
		return exitStatus(err)
	case <-ctx.Done():
	}
	_ = cmd.Process.Signal(syscall.SIGTERM) // fails only when it is gone
	select {
	case err := <-exited:
		return exitStatus(err)
	case <-time.After(killDelay):
	}
	_ = cmd.Process.Kill()
	return exitStatus(<-exited)
}

// exitStatus makes an exit code of what Wait returned.
func exitStatus(err error) (int, error) {
	if err == nil {
		return 0, nil
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return 0, fmt.Errorf("wait for the process in the network namespace: %w", err)
	}
	if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		return 128 + int(status.Signal()), nil
	}
	return exit.ExitCode(), nil
}

// LAN is the network Setup made. Its methods are safe for concurrent use.
type LAN struct {
	routers []netip.Prefix // never changes
}

// Setup makes the LAN, once, in the process Reexec started. Each of routers is an address of the router with the
// length of its network. The hosts must be in one of these networks. Their addresses are this machine's own, so that a
// socket can send from them, and are in its neighbour table as if they were not.
func Setup(ctx context.Context, routers []netip.Prefix, hosts []Host) (*LAN, error) {
	if !Inside() {
		return nil, errors.New("refusing to change the network outside of the simulator's namespace")
	}
	l := &LAN{routers: slices.Clone(routers)}
	commands := []string{
		"link set lo up",
		"link add " + device + " type dummy",
		"link set " + device + " multicast on", // off for this type; before up, which makes the routes
		"link set " + device + " up",
	}
	for _, r := range l.routers {
		if !r.IsValid() {
			return nil, errors.New("invalid address of the router")
		}
		commands = append(commands, addrCommand(r))
	}
	for _, h := range hosts {
		addr, err := l.addrCommand(h.Addr)
		if err != nil {
			return nil, err
		}
		neighbour, err := neighbourCommand(h.Addr, h.MAC)
		if err != nil {
			return nil, err
		}
		commands = append(commands, addr, neighbour)
	}
	if err := ip(ctx, commands...); err != nil {
		return nil, fmt.Errorf("set up the simulated network: %w", err)
	}
	return l, nil
}

// AddAddr makes one more address usable as a source. Adding one that is there is no error.
func (l *LAN) AddAddr(ctx context.Context, addr netip.Addr) error {
	command, err := l.addrCommand(addr)
	if err != nil {
		return err
	}
	if err := ip(ctx, command); err != nil {
		return fmt.Errorf("add address %s: %w", addr, err)
	}
	return nil
}

// AddOutside is AddAddr for an address in none of the router's networks: a link-local one, or one from a network that
// somebody else announces. bits is the length of its network.
func (l *LAN) AddOutside(ctx context.Context, addr netip.Addr, bits int) error {
	p := netip.PrefixFrom(normalize(addr), bits)
	if !p.IsValid() {
		return fmt.Errorf("add address %s: invalid", p)
	}
	if err := ip(ctx, addrCommand(p)); err != nil {
		return fmt.Errorf("add address %s: %w", addr, err)
	}
	return nil
}

// AddNeighbour sets the neighbour entry of an address, in place of one that is there.
func (l *LAN) AddNeighbour(ctx context.Context, addr netip.Addr, mac string) error {
	command, err := neighbourCommand(addr, mac)
	if err != nil {
		return err
	}
	if err := ip(ctx, command); err != nil {
		return fmt.Errorf("add neighbour %s: %w", addr, err)
	}
	return nil
}

// addrCommand adds a host's address with the length of the router's network it is in.
func (l *LAN) addrCommand(addr netip.Addr) (string, error) {
	addr = normalize(addr)
	for _, r := range l.routers {
		if r.Contains(addr) {
			return addrCommand(netip.PrefixFrom(addr, r.Bits())), nil
		}
	}
	return "", fmt.Errorf("address %s is in none of the router's networks", addr)
}

// addrCommand is the ip command that adds an address. IPv6 without duplicate address detection: until that is through,
// no socket can use the address.
func addrCommand(p netip.Prefix) string {
	command := "addr replace " + p.String() + " dev " + device
	if p.Addr().Is6() {
		command += " nodad"
	}
	return command
}

// neighbourCommand is the ip command that sets a neighbour entry.
func neighbourCommand(addr netip.Addr, mac string) (string, error) {
	if !addr.IsValid() {
		return "", errors.New("invalid address of a neighbour")
	}
	hw, err := net.ParseMAC(mac)
	if err != nil {
		return "", fmt.Errorf("neighbour %s: %w", addr, err)
	}
	if len(hw) != 6 {
		return "", fmt.Errorf("neighbour %s: %q is no Ethernet address", addr, mac)
	}
	return fmt.Sprintf("neigh replace %s lladdr %s dev %s nud permanent", normalize(addr), hw, device), nil
}

// normalize gives an address the spelling ip takes.
func normalize(addr netip.Addr) netip.Addr { return addr.Unmap().WithZone("") }

// ip runs commands of iproute2 in one process, up to the first that fails.
func ip(ctx context.Context, commands ...string) error {
	cmd := exec.CommandContext(ctx, "ip", "-batch", "-")
	cmd.Stdin = strings.NewReader(strings.Join(commands, "\n") + "\n")
	return runIP(cmd)
}

// runIP runs cmd. Its error has what the command wrote to stderr.
func runIP(cmd *exec.Cmd) error {
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	if message := strings.TrimSpace(stderr.String()); err != nil && message != "" {
		return fmt.Errorf("ip: %w: %s", err, message)
	}
	if err != nil {
		return fmt.Errorf("ip: %w", err)
	}
	return nil
}
