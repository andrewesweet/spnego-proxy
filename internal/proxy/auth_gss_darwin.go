//go:build darwin

package proxy

/*
#cgo darwin CFLAGS: -DGSS_USE_APPLE_FRAMEWORK
#cgo darwin LDFLAGS: -framework GSS
#include "gss_darwin.h"
#include <stdlib.h>
*/
import "C"

import (
	"encoding/base64"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"unsafe"
)

// GSSTokenProvider uses the macOS native GSS-API framework (Heimdal) for SPNEGO token acquisition.
type GSSTokenProvider struct {
	spn string
	mu  sync.Mutex
}

// NewGSSTokenProvider creates a token provider that uses the macOS GSS-API framework.
func NewGSSTokenProvider(proxyHost, explicitSPN string) (*GSSTokenProvider, error) {
	spn := explicitSPN
	if spn == "" {
		spn = "HTTP@" + extractHost(proxyHost)
	} else {
		spn = normalizeSPN(spn, '@', '/')
	}
	slog.Info("using macOS GSS-API", "spn", spn)
	return &GSSTokenProvider{spn: spn}, nil
}

// GetToken acquires a base64-encoded SPNEGO token via the macOS GSS-API framework.
func (g *GSSTokenProvider) GetToken() (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	cspn := C.CString(g.spn)
	defer C.free(unsafe.Pointer(cspn))

	result := C.acquire_spnego_token(cspn)
	if result.error_code != 0 {
		msg := C.GoString(&result.error_msg[0])
		hint := ""
		if ccname := os.Getenv("KRB5CCNAME"); ccname != "" {
			hint = fmt.Sprintf(" (KRB5CCNAME=%s; try 'klist' to check credentials or 'kinit' to refresh)", ccname)
		} else {
			hint = " (try 'klist' to check credentials or 'kinit' to refresh)"
		}
		// GSS does not tell an empty cache from an unreachable KDC.
		return "", &CredentialError{authError{msg: fmt.Sprintf("GSS-API error: %s%s", msg, hint), cause: errCacheUnknown}}
	}
	if result.data == nil || result.length == 0 {
		return "", &NegotiationError{authError{msg: "GSS-API returned empty token"}}
	}
	defer C.free_token_data(result.data)

	tokenBytes := C.GoBytes(result.data, C.int(result.length))
	return base64.StdEncoding.EncodeToString(tokenBytes), nil
}

// Close releases any resources held by the provider.
func (g *GSSTokenProvider) Close() error {
	return nil
}

// NewNativeTokenProvider on darwin uses the GSS-API framework.
// It leaves the cache alone, because the library may contact a KDC.
func NewNativeTokenProvider(proxy, spn string) (TokenProvider, error) {
	return NewGSSTokenProvider(proxy, spn)
}
