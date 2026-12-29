package env

import (
	"strings"

	"github.com/andrewesweet/spnego-proxy/lab/verifier"
)

func VerifyToken(k *KDC, b64 string) (string, error) {
	return verifier.Verify(k.Krb5Conf, k.Keytab, strings.TrimSpace(b64))
}

func InspectToken(k *KDC, b64 string) (verifier.Token, error) {
	return verifier.Inspect(k.Krb5Conf, k.Keytab, strings.TrimSpace(b64))
}
