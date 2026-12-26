package env

import (
	"strings"

	"github.com/andrewesweet/spnego-proxy/lab/verifier"
)

// VerifyToken checks a base64 SPNEGO token with MIT GSSAPI and the KDC's
// keytab, returning the authenticated client principal.
func VerifyToken(k *KDC, b64 string) (string, error) {
	return verifier.Verify(k.Krb5Conf, k.Keytab, strings.TrimSpace(b64))
}
