package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Run the real prompt on a private terminal. Compare the input in the
// child so that the only bytes crossing back are the prompt and newline.
func TestGetPasswordReadsFromTerminal(t *testing.T) {
	const sample = "synthetic terminal sample"
	if os.Getenv("PROXY_TEST_TERMINAL") == "1" {
		got, err := getPassword("")
		if err != nil || string(got) != sample {
			t.Fatal("terminal input did not match the sample")
		}
		return
	}
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = master.Close() }()
	fd := int(master.Fd())
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = slave.Close() }()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestGetPasswordReadsFromTerminal$") //nolint:gosec // re-execute this test binary
	cmd.Env = append(os.Environ(), "PROXY_TEST_TERMINAL=1")
	cmd.Stdin, cmd.Stderr = slave, slave
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			cancel()
			_ = cmd.Wait()
		}
	}()
	for {
		state, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
		if err != nil {
			t.Fatal(err)
		}
		if state.Lflag&unix.ECHO == 0 {
			break
		}
		if ctx.Err() != nil {
			t.Fatal("terminal echo stayed on")
		}
		time.Sleep(time.Millisecond)
	}
	if _, err := io.WriteString(master, sample+"\n"); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	_ = slave.Close()
	out, err := io.ReadAll(master)
	if err != nil && !errors.Is(err, unix.EIO) {
		t.Fatal(err)
	}
	if string(out) != "Password: \r\n" {
		t.Errorf("unexpected prompt or input echoed, got %d bytes", len(out))
	}
}
