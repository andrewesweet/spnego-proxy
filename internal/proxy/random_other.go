//go:build !linux

package proxy

import "crypto/rand"

func readRandom(p []byte) error {
	_, err := rand.Read(p)
	return err
}
