package memsec

import (
	"crypto/rand"
	"encoding"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"sync"
)

const redactedPlaceholder = "[REDACTED]"

// Compile-time checks ensuring *Secret implements all leak-prevention interfaces.
var (
	_ fmt.Stringer           = (*Secret)(nil)
	_ fmt.GoStringer         = (*Secret)(nil)
	_ slog.LogValuer         = (*Secret)(nil)
	_ json.Marshaler         = (*Secret)(nil)
	_ encoding.TextMarshaler = (*Secret)(nil)
)

// Secret holds sensitive key material in an owned byte slice with explicit
// destruction, concurrency-safe scoped access, and leak-prevention hooks.
//
// Secret values must always be passed by pointer (*Secret) and never copied.
type Secret struct {
	mu        sync.RWMutex
	buf       []byte
	destroyed bool
}

// New creates a new Secret by defensively copying src.
// The caller retains ownership of src and is responsible for zeroizing it.
func New(src []byte) *Secret {
	buf := make([]byte, len(src))
	copy(buf, src)
	return &Secret{buf: buf}
}

// Take creates a new Secret from a copy of src and immediately zeroizes src.
// Copying ensures Secret owns its backing array exclusively, even if src is a
// sub-slice or the caller retains aliases to src.
func Take(src []byte) *Secret {
	s := New(src)
	Zeroize(src)
	return s
}

// NewRandom generates a new Secret containing n cryptographically secure random bytes.
func NewRandom(n int) (*Secret, error) {
	if n <= 0 {
		return nil, ErrInvalidLength
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		Zeroize(buf)
		return nil, fmt.Errorf("memsec: generate random bytes: %w", err)
	}
	return &Secret{buf: buf}, nil
}

// Destroy zeroizes the underlying key material and marks the Secret as destroyed.
// It is safe to call on a nil Secret or multiple times (idempotent).
func (s *Secret) Destroy() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.destroyed {
		return
	}
	Zeroize(s.buf[:cap(s.buf)])
	s.buf = nil
	s.destroyed = true
}

// IsDestroyed reports whether s is nil or has been destroyed.
func (s *Secret) IsDestroyed() bool {
	if s == nil {
		return true
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.destroyed
}

// Len returns the byte length of the secret, or 0 if s is nil or destroyed.
func (s *Secret) Len() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.destroyed {
		return 0
	}
	return len(s.buf)
}

// Use provides scoped access to a temporary copy of the secret bytes.
// The temporary copy is automatically zeroized when fn returns (even on panic).
// Callers must NOT call s.Destroy() inside fn, as Use holds a read lock.
func (s *Secret) Use(fn func(raw []byte) error) error {
	if s == nil {
		return ErrDestroyed
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.destroyed {
		return ErrDestroyed
	}
	if fn == nil {
		return nil
	}

	tmp := make([]byte, len(s.buf))
	copy(tmp, s.buf)
	defer Zeroize(tmp)

	return fn(tmp)
}

// Clone creates an independent copy of the Secret.
func (s *Secret) Clone() (*Secret, error) {
	if s == nil {
		return nil, ErrDestroyed
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.destroyed {
		return nil, ErrDestroyed
	}
	return New(s.buf), nil
}

// Equal compares two Secrets in constant time.
// Returns false if either Secret is nil or destroyed.
func (s *Secret) Equal(other *Secret) bool {
	if s == nil || other == nil {
		return false
	}
	if s == other {
		s.mu.RLock()
		defer s.mu.RUnlock()
		return !s.destroyed
	}

	a, okA := s.snapshot()
	if !okA {
		return false
	}
	defer Zeroize(a)

	b, okB := other.snapshot()
	if !okB {
		return false
	}
	defer Zeroize(b)

	return Equal(a, b)
}

// snapshot returns a temporary copy of s.buf if the Secret is alive.
// Acquiring and releasing each lock independently avoids lock-ordering deadlocks.
func (s *Secret) snapshot() ([]byte, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.destroyed {
		return nil, false
	}
	cp := make([]byte, len(s.buf))
	copy(cp, s.buf)
	return cp, true
}

// String implements fmt.Stringer to prevent leaking key material via %s or %v.
func (s *Secret) String() string {
	return redactedPlaceholder
}

// GoString implements fmt.GoStringer to prevent leaking key material via %#v.
func (s *Secret) GoString() string {
	return "memsec.Secret(" + redactedPlaceholder + ")"
}

// LogValue implements slog.LogValuer to prevent leaking key material in structured logs.
func (s *Secret) LogValue() slog.Value {
	return slog.StringValue(redactedPlaceholder)
}

// MarshalJSON implements json.Marshaler and always fails closed to prevent accidental serialization.
func (s *Secret) MarshalJSON() ([]byte, error) {
	return nil, ErrMarshalForbidden
}

// MarshalText implements encoding.TextMarshaler and always fails closed to prevent accidental serialization.
func (s *Secret) MarshalText() ([]byte, error) {
	return nil, ErrMarshalForbidden
}
