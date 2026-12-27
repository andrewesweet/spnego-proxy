//go:build !unix

package proxy

import (
	"io"
	"os"
	"time"
)

func readPasswordPipe(f *os.File, deadline time.Time, limit int) ([]byte, error) {
	if err := f.SetReadDeadline(deadline); err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(f, int64(limit)))
}
