package env

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

func proxyArgs(bin, addr, upstream string, k *KDC) []string {
	return []string{
		bin,
		"-addr", addr,
		"-proxy", upstream,
		"-config", k.Krb5Conf,
		"-user", k.User,
		"-realm", k.Realm,
		"-password-file", k.PasswordFile,
		"-spn", k.SPN,
	}
}

// TimeStartup measures from starting the process to its first 200, Kerberos
// login included. It skips the cgroup scope, whose set-up would be counted.
// The proxy gets the variables that WithEnv attached to ctx.
func TimeStartup(ctx context.Context, bin string, k *KDC, upstream string, l Limits) (time.Duration, error) {
	port, err := FreePort()
	if err != nil {
		return 0, err
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	cmd := exec.CommandContext(ctx, "taskset", append([]string{"-c", l.CPUs}, proxyArgs(bin, addr, upstream, k)...)...)
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); !strings.EqualFold(name, "NO_PROXY") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	for name, v := range envFromContext(ctx, l) {
		cmd.Env = append(cmd.Env, name+"="+v)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	start := time.Now()
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(exited)
	}()
	defer func() {
		_ = cmd.Process.Kill()
		<-exited
	}()
	for time.Since(start) < 15*time.Second {
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			select {
			case <-exited:
				return 0, fmt.Errorf("the proxy ended before it answered: %v", cmd.ProcessState)
			case <-time.After(200 * time.Microsecond):
			}
			continue
		}
		defer conn.Close()
		_ = conn.SetDeadline(start.Add(15 * time.Second))
		if _, err := io.WriteString(conn, "GET http://any/bytes/64?seed=start HTTP/1.1\r\nHost: any\r\n\r\n"); err != nil {
			return 0, err
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			return 0, err
		}
		took := time.Since(start)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return 0, fmt.Errorf("first response was %d", resp.StatusCode)
		}
		return took, nil
	}
	return 0, errors.New("no response within 15 s")
}
