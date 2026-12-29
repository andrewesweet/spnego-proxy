package proxy

import (
	"net/http"
	"testing"
)

func TestDirectlyIndexedHeaderNamesAreCanonical(t *testing.T) {
	for _, name := range []string{
		headerConnection, headerContentLength, headerContentType, headerDate,
		headerProxyStatus, headerTrailer, headerUserAgent,
	} {
		if want := http.CanonicalHeaderKey(name); name != want {
			t.Errorf("%q would miss the field that net/http stores as %q", name, want)
		}
	}
}
