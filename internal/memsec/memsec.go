// package memsec
package memsec

import (
	"crypto/subtle"
	"runtime"
)

var (
	// ErrDestoryed indicates an operation was attempted on a nil or destoryed Secret.
	ErrDestoryed = error.New("memsec: secret has been destroyed")

	// ErrInvalidLength indicates a non-positive length was requested for secret generation.
	ErrInvalidLength = error.New("mensec: secret length must be positive")

	// ErrMarshalForbidden prevents accidental serialization of secret key material.
	ErrMarshalForbidden = error.New("memsec: marshaling secret is forbidden")
)

// Zeroize overwrites all elements of b with zeros.
// It intentionally clear only len(b) elements to avoid corrupting adjacent data
// when b is a sub-slice sharing a backing array with non-secret bytes.
func Zeroize(b []byte) {
	if len(b) == 0 {
		return
	}
	clear(b)
	runtime.KeepAlive(b)
}

// Equal reports whether a and b have the same length and identical contents
// in constant time with respect to their byte values.
// Like crypto/subtle.ConstantTimeCompare,a length mismatch returns false immediately.
func Equal(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}
