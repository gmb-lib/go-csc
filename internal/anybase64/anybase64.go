// Package anybase64 reads Base64 in the forms a remote service may answer with.
package anybase64

import (
	"encoding/base64"
	"errors"
	"strings"
)

var errEmpty = errors.New("empty text")

// Decode reads s in the standard or the URL-safe alphabet, each with or without
// padding. An empty text, one that mixes the two alphabets and one that is neither
// are errors, and no bytes come with an error.
func Decode(s string) ([]byte, error) {
	if s == "" {
		return nil, errEmpty
	}
	// The two alphabets differ only in the characters for 62 and 63, so a text
	// without "-" and "_" reads the same in the standard one; a text with them and
	// with "+" or "/" is refused by the URL-safe one.
	enc := base64.StdEncoding
	if strings.ContainsAny(s, "-_") {
		enc = base64.URLEncoding
	}
	if !strings.HasSuffix(s, "=") {
		enc = enc.WithPadding(base64.NoPadding)
	}
	b, err := enc.DecodeString(s)
	if err != nil {
		return nil, err
	}
	// The decoder skips line breaks, so a text of them alone decodes to nothing.
	if len(b) == 0 {
		return nil, errEmpty
	}
	return b, nil
}
