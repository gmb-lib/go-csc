package lvrtc

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"
)

// A digest is the same digest in whichever Base64 form it is echoed; the
// comparison is between bytes.
func TestBoundReadsEveryBase64Form(t *testing.T) {
	// The bytes use the characters in which the two alphabets differ, at a length
	// that needs padding.
	d := []byte{0xfb, 0xff, 0xbf, 0xff}
	bound := func(v string, want []byte) error {
		return Bound(DigestSigning{SignIdentityID: "c", NumSignatures: 1, Digests: []Digest{{Value: v}}}, "c", [][]byte{want})
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		v := enc.EncodeToString(d)
		if err := bound(v, d); err != nil {
			t.Errorf("%q: %v", v, err)
		}
		if err := bound(v, bytes.Repeat([]byte{1}, 4)); !errors.Is(err, ErrNotBound) {
			t.Errorf("%q for another digest: %v", v, err)
		}
		if err := bound(v, d[:3]); !errors.Is(err, ErrNotBound) {
			t.Errorf("%q for a shorter digest: %v", v, err)
		}
	}
	for _, v := range []string{"", "!!!!", "+_-/_w==", "-/+/_w", "-_-__w=", base64.StdEncoding.EncodeToString(d) + "!"} {
		if err := bound(v, d); !errors.Is(err, ErrNotBound) {
			t.Errorf("%q: want ErrNotBound, got %v", v, err)
		}
	}
	// An empty value binds nothing, not even an empty digest.
	if err := bound("", nil); !errors.Is(err, ErrNotBound) {
		t.Errorf("empty value: %v", err)
	}
}
