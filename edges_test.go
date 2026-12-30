package csc

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// [CSC API §8.2.3] — a success without request_uri is told as what it is: the
// status the service answered with and its answer, kept in Body and out of the text.
func TestPushedAuthorizeWithoutRequestURI(t *testing.T) {
	bodies := map[string]string{
		"no member":    `{"expires_in":60}`,
		"empty member": `{"request_uri":"","expires_in":60}`,
		"error shaped": `{"error":"code-from-the-body","error_description":"words-from-the-body"}`,
		"empty body":   ``,
	}
	for name, body := range bodies {
		for _, status := range []int{200, 201} {
			t.Run(name+" "+strconv.Itoa(status), func(t *testing.T) {
				s, got := server(t, map[string]string{"/csc/v2/oauth2/pushed_authorize": body}, status)
				c := client(s, Specification)
				par, err := c.PushedAuthorize(context.Background(), AuthorizationRequest{})
				if !errors.Is(err, ErrNoRequestURI) {
					t.Fatalf("want ErrNoRequestURI, got %v", err)
				}
				var e *Error
				if !errors.As(err, &e) {
					t.Fatalf("want *Error, got %T", err)
				}
				if e.Method != "oauth2/pushed_authorize" || e.Status != status || string(e.Body) != body {
					t.Fatalf("method %q status %d body %q", e.Method, e.Status, e.Body)
				}
				text := err.Error()
				if !strings.Contains(text, "HTTP "+strconv.Itoa(status)) || !strings.Contains(text, "without request_uri") || strings.Contains(text, "non-JSON") {
					t.Fatalf("text: %s", text)
				}
				for _, hidden := range []string{"from-the-body", "expires_in", c.ClientSecret} {
					if strings.Contains(text, hidden) {
						t.Fatalf("the text must not hold %q: %s", hidden, text)
					}
				}
				if par.RequestURI != "" || !par.IssuedAt.IsZero() || len(*got) != 1 {
					t.Fatalf("par %+v after %d requests", par, len(*got))
				}
			})
		}
	}
}

// A refusal is not a success without request_uri.
func TestPushedAuthorizeRefusalIsNotErrNoRequestURI(t *testing.T) {
	s, _ := server(t, map[string]string{"/csc/v2/oauth2/pushed_authorize": `{"error":"invalid_request"}`}, 400)
	_, err := client(s, Specification).PushedAuthorize(context.Background(), AuthorizationRequest{})
	var e *Error
	if !errors.As(err, &e) || e.Status != 400 || errors.Is(err, ErrNoRequestURI) {
		t.Fatalf("got %v", err)
	}
	if want := "csc: oauth2/pushed_authorize answered HTTP 400 invalid_request"; err.Error() != want {
		t.Fatalf("text %q, want %q", err, want)
	}
}

func signature(s string) ([]byte, error) {
	return SignHashResponse{Signatures: []string{s}}.Signature(0)
}

var base64Forms = map[string]*base64.Encoding{
	"base64":             base64.StdEncoding,
	"base64 unpadded":    base64.RawStdEncoding,
	"base64url":          base64.URLEncoding,
	"base64url unpadded": base64.RawURLEncoding,
}

// A signature is read in either alphabet, padded or not.
func TestSignatureBase64Forms(t *testing.T) {
	// Every length up to two P-521 values, so that each padding length occurs; the
	// bytes use the characters in which the two alphabets differ.
	for n := 1; n <= 132; n++ {
		want := bytes.Repeat([]byte{0xfb, 0xff, 0xbf, 0x01, 0x7e}, 27)[:n]
		for name, enc := range base64Forms {
			got, err := signature(" " + enc.EncodeToString(want) + "\n")
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("%s, %d bytes: %x %v", name, n, got, err)
			}
		}
	}
}

// A signature may use only one of the two characters in which an alphabet
// differs, so each of them alone has to name it.
func TestSignatureBase64OneDifferingCharacter(t *testing.T) {
	for text, want := range map[string][]byte{
		"____": {0xff, 0xff, 0xff}, "////": {0xff, 0xff, 0xff}, "_w": {0xff},
		"----": {0xfb, 0xef, 0xbe}, "++++": {0xfb, 0xef, 0xbe}, "-A==": {0xf8},
	} {
		if got, err := signature(text); err != nil || !bytes.Equal(got, want) {
			t.Errorf("%q: got %x %v, want %x", text, got, err, want)
		}
	}
}

// A text that is valid in several forms reads as the same bytes in each of them,
// so which one is tried does not matter.
func TestSignatureBase64FormsAgree(t *testing.T) {
	for _, s := range []string{"c2ln", "c2lnbmF0", "c2k=", "c2k", "cw==", "cw", "cx", "-_8", "+/8="} {
		got, err := signature(s)
		if err != nil {
			t.Fatalf("%q: %v", s, err)
		}
		valid := 0
		for name, enc := range base64Forms {
			b, err := enc.DecodeString(s)
			if err != nil {
				continue
			}
			valid++
			if !bytes.Equal(b, got) {
				t.Fatalf("%q as %s is %x, Signature says %x", s, name, b, got)
			}
		}
		if valid == 0 {
			t.Fatalf("%q is valid in no form", s)
		}
	}
}

func TestSignatureNotBase64(t *testing.T) {
	for _, s := range []string{
		"+_8=", "+_8", "-/8=", "-/8", "ab+-", "ab/_", // both alphabets
		"c2ln!", "c2 ln", "c2.ln", // neither
		"c", "c2lnc", "c2k==", "cw=", "-_8==", "=", "====", "c2=k", // wrong length or padding
	} {
		if got, err := signature(s); err == nil || got != nil {
			t.Errorf("%q: want a refusal and no bytes, got %x %v", s, got, err)
		}
	}
}

// One trailing slash, several or none: every address is built with exactly one.
func TestAddressesWithTrailingSlashes(t *testing.T) {
	var paths []string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		body := `{}`
		switch {
		case strings.HasSuffix(r.URL.Path, "pushed_authorize"):
			body = `{"request_uri":"urn:x"}`
		case strings.HasSuffix(r.URL.Path, "token"):
			body = `{"access_token":"tok"}`
		}
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(s.Close)
	ctx := context.Background()

	for _, slashes := range []string{"", "/", "///"} {
		for _, separate := range []bool{false, true} {
			c := &Client{BaseURI: s.URL + "/csc/v2" + slashes}
			oauth := s.URL + "/csc/v2"
			if separate {
				c.OAuthBase = s.URL + "/as" + slashes
				oauth = s.URL + "/as"
			}
			paths = nil
			_, e1 := c.Info(ctx)
			_, e2 := c.CredentialsList(ctx, "t", CredentialsListRequest{})
			_, e3 := c.CredentialsInfo(ctx, "t", CredentialsInfoRequest{})
			_, e4 := c.SignHash(ctx, "t", SignHashRequest{})
			_, e5 := c.PushedAuthorize(ctx, AuthorizationRequest{})
			_, e6 := c.Token(ctx, "code", "r", "v")
			if err := errors.Join(e1, e2, e3, e4, e5, e6); err != nil {
				t.Fatalf("%q separate=%v: %v", slashes, separate, err)
			}
			prefix := strings.TrimPrefix(oauth, s.URL)
			want := []string{
				"/csc/v2/info", "/csc/v2/credentials/list", "/csc/v2/credentials/info", "/csc/v2/signatures/signHash",
				prefix + "/oauth2/pushed_authorize", prefix + "/oauth2/token",
			}
			if got := strings.Join(paths, " "); got != strings.Join(want, " ") {
				t.Errorf("%q separate=%v: paths %s", slashes, separate, got)
			}
			for _, u := range []string{c.AuthorizeURL(PushedAuthorization{RequestURI: "r"}), c.AuthorizeURLClassic(AuthorizationRequest{})} {
				if !strings.HasPrefix(u, oauth+"/oauth2/authorize?") {
					t.Errorf("%q separate=%v: authorize URL %s", slashes, separate, u)
				}
			}
		}
	}
}

// The package text names the functions that exist.
func TestPackageTextNamesAuthorizeURLClassic(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "csc.go", nil, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.Doc.Text(), "or AuthorizeURLClassic for the classic entry") {
		t.Fatal("the package text must name AuthorizeURLClassic for the classic entry")
	}
}
