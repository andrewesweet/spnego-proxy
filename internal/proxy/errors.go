package proxy

type authError struct {
	msg   string
	cause error
}

func (e *authError) Error() string { return e.msg }

func (e *authError) Unwrap() error { return e.cause }

// CredentialError indicates that token acquisition failed because Kerberos credentials are unavailable.
type CredentialError struct{ authError }

// NegotiationError indicates that SPNEGO/Kerberos negotiation failed after credentials were available.
type NegotiationError struct{ authError }
