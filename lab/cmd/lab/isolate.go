package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

// WSL's mirrored networking routes 127.0.0.1 through a Hyper-V adapter, and a closed
// port on the host path times out instead of refusing. These commands run in a
// private network namespace with no route out.
var isolated = map[string]bool{
	"bench": true, "check": true, "conform": true, "mutants": true, "native": true, "selftest": true,
}

const (
	netEnv         = "LAB_NET"
	outsideEnv     = "LAB_NET_OUTSIDE"
	ownNet         = "/proc/self/ns/net"
	capBindService = 10
	capNetAdm      = 12
	capNetRaw      = 13
	siocgflags     = 0x8913
	siocsflags     = 0x8914
)

func isolate(args []string) (code int, done bool) {
	if !isolated[args[0]] {
		return 0, false
	}
	switch os.Getenv(netEnv) {
	case "host":
		return 0, false
	case "private":
		if err := ownNamespace(); err != nil {
			fmt.Fprintln(os.Stderr, "lab:", err)
			return 1, true
		}
		if err := loopbackUp(); err != nil {
			fmt.Fprintln(os.Stderr, "lab: bring up private loopback:", err)
			return 1, true
		}
		if out, err := exec.Command("ip", "route", "add", "192.0.2.0/24", "dev", "lo").CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "lab: add a silent test network: %v: %s\n", err, out)
			return 1, true
		}
		return 0, false
	}

	outside, err := os.Readlink(ownNet)
	if err != nil {
		fmt.Fprintln(os.Stderr, "lab:", err)
		return 1, true
	}

	// Pdeathsig follows the parent's OS thread, so keep it.
	runtime.LockOSThread()
	cmd := exec.Command("/proc/self/exe", args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = append(os.Environ(), netEnv+"=private", outsideEnv+"="+outside)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: os.Getuid(), HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: os.Getgid(), HostID: os.Getgid(), Size: 1}},
		AmbientCaps: []uintptr{capNetAdm, capNetRaw, capBindService},
		Pdeathsig:   syscall.SIGTERM,
	}
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "lab: private network namespace: %v (set %s=host to measure over the host's network)\n", err, netEnv)
		return 1, true
	}
	go func() {
		for s := range sigs {
			if s == syscall.SIGTERM {
				_ = cmd.Process.Signal(s)
			}
		}
	}()
	err = cmd.Wait()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0, true
	case errors.As(err, &exit) && exit.ExitCode() >= 0:
		return exit.ExitCode(), true
	default:
		fmt.Fprintln(os.Stderr, "lab:", err)
		return 1, true
	}
}

// ownNamespace keeps the lab from changing routes, socket buffers and ports of a host on which somebody set LAB_NET=private by hand.
func ownNamespace() error {
	outside := os.Getenv(outsideEnv)
	inside, err := os.Readlink(ownNet)
	if err != nil {
		return err
	}
	if outside == "" || inside == outside {
		return fmt.Errorf("%s=private is set by the lab itself, and this is not its own network namespace; unset it", netEnv)
	}
	return nil
}

func loopbackUp() error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	var ifr struct {
		name  [syscall.IFNAMSIZ]byte
		flags uint16
		_     [22]byte
	}
	copy(ifr.name[:], "lo")
	for _, op := range []uintptr{siocgflags, siocsflags} {
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), op, uintptr(unsafe.Pointer(&ifr))); e != 0 {
			return e
		}
		ifr.flags |= syscall.IFF_UP
	}
	return nil
}

// Linux lets every socket grow to 6 MiB in and 4 MiB out under a machine-wide
// TCP memory limit; bulk runs reached it and lost segments to retransmissions.
func limitSocketBuffers() error {
	if os.Getenv(netEnv) != "private" {
		return nil
	}
	for name, value := range map[string]string{"tcp_rmem": "4096 131072 1048576", "tcp_wmem": "4096 16384 1048576"} {
		if err := os.WriteFile("/proc/sys/net/ipv4/"+name, []byte(value), 0); err != nil {
			return err
		}
	}
	return nil
}

func addDelay(rtt time.Duration) error {
	if os.Getenv(netEnv) != "private" {
		return errors.New("an emulated delay needs the private network namespace")
	}
	oneWay := fmt.Sprintf("%dus", (rtt / 2).Microseconds())
	// The default queue of 1000 packets would drop bulk traffic and measure loss.
	out, err := exec.Command("tc", "qdisc", "add", "dev", "lo", "root", "netem", "delay", oneWay, "limit", "100000").CombinedOutput()
	if err != nil {
		return fmt.Errorf("tc netem: %w: %s", err, out)
	}
	return nil
}
