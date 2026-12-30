package csc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
)

// The calls of the client, each with the path it posts to.
var calls = []struct {
	method string
	call   func(*Client) error
}{
	{"info", func(c *Client) error { _, err := c.Info(context.Background()); return err }},
	{"oauth2/pushed_authorize", func(c *Client) error {
		_, err := c.PushedAuthorize(context.Background(), AuthorizationRequest{})
		return err
	}},
	{"oauth2/token", func(c *Client) error { _, err := c.Token(context.Background(), "c", "r", "v"); return err }},
	{"credentials/list", func(c *Client) error {
		_, err := c.CredentialsList(context.Background(), "t", CredentialsListRequest{})
		return err
	}},
	{"credentials/info", func(c *Client) error {
		_, err := c.CredentialsInfo(context.Background(), "t", CredentialsInfoRequest{CredentialID: "c1"})
		return err
	}},
	{"signatures/signHash", func(c *Client) error {
		_, err := c.SignHash(context.Background(), "t", SignHashRequest{Hashes: [][]byte{{1}}})
		return err
	}},
}

func answered(t *testing.T, method string, status int, body string, call func(*Client) error) (*Error, error) {
	t.Helper()
	s, _ := server(t, map[string]string{"/csc/v2/" + method: body}, status)
	err := call(client(s, Specification))
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("want *Error, got %T %v", err, err)
	}
	if e.Method != method || e.Status != status {
		t.Fatalf("method %q status %d", e.Method, e.Status)
	}
	return e, err
}

// A success that cannot be decoded keeps its status and its answer, the answer
// out of the text.
func TestAnswerNotJSON(t *testing.T) {
	for _, c := range calls {
		if c.method == "oauth2/token" {
			continue
		}
		for _, body := range []string{`<html>proxy-page-marker</html>`, `"proxy-page-marker"`} {
			for _, status := range []int{200, 201} {
				t.Run(c.method+" "+strconv.Itoa(status), func(t *testing.T) {
					e, err := answered(t, c.method, status, body, c.call)
					if !errors.Is(err, ErrNotJSON) || errors.Is(err, ErrAnswerTooLong) {
						t.Fatalf("want ErrNotJSON, got %v", err)
					}
					var syntax *json.SyntaxError
					var kind *json.UnmarshalTypeError
					if !errors.As(err, &syntax) && !errors.As(err, &kind) {
						t.Fatalf("the JSON error is not wrapped: %v", err)
					}
					if string(e.Body) != body {
						t.Fatalf("body %q", e.Body)
					}
					want := fmt.Sprintf("csc: %s answered HTTP %d with a body that is not the JSON the specification defines (%d bytes in Body)", c.method, status, len(body))
					if err.Error() != want {
						t.Fatalf("text %q, want %q", err, want)
					}
				})
			}
		}
	}
}

// Every value the chain of an error holds, printed in every way.
func everything(err error) string {
	var b strings.Builder
	var walk func(error)
	walk = func(err error) {
		if err == nil {
			return
		}
		fmt.Fprintf(&b, "%s|%v|%+v|%#v|", err.Error(), err, err, err)
		if e, ok := err.(*Error); ok { //nolint:errorlint // this link of the chain only
			fmt.Fprintf(&b, "%s|%s|%s|", e.Body, e.Code, e.Description)
		}
		switch u := err.(type) { //nolint:errorlint // this link of the chain only
		case interface{ Unwrap() error }:
			walk(u.Unwrap())
		case interface{ Unwrap() []error }:
			for _, x := range u.Unwrap() {
				walk(x)
			}
		}
	}
	walk(err)
	return b.String()
}

// The answer of oauth2/token may hold a token: no part of it is kept.
func TestTokenAnswerIsNotKept(t *testing.T) {
	token := calls[2]
	for name, body := range map[string]string{
		"page":         `<html>SECRETMARKER</html>`,
		"starts wrong": `Z{"access_token":"SECRETMARKER"}`,
		"cut":          `{"access_token":"SECRETMARKER`,
		"wrong type":   `{"access_token":"SECRETMARKER","expires_in":98765432109876543210}`,
		"too long":     `{"access_token":"SECRETMARKER","x":"` + strings.Repeat("a", maxAnswer) + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			e, err := answered(t, token.method, 200, body, token.call)
			want := ErrNotJSON
			if name == "too long" {
				want = ErrAnswerTooLong
			}
			if !errors.Is(err, want) {
				t.Fatalf("want %v, got %.200v", want, err)
			}
			if e.Body != nil || e.Code != "" || e.Description != "" {
				t.Fatalf("kept: %d bytes, %q, %q", len(e.Body), e.Code, e.Description)
			}
			var syntax *json.SyntaxError
			var kind *json.UnmarshalTypeError
			if errors.As(err, &syntax) || errors.As(err, &kind) {
				t.Fatal("the JSON error quotes the answer and must not be wrapped")
			}
			all := everything(err)
			for _, part := range []string{"SECRETMARKER", "98765", "access_token", "<html", "'Z'"} {
				if strings.Contains(all, part) {
					t.Fatalf("the error holds %q of the answer", part)
				}
			}
		})
	}
}

// A refusal by oauth2/token is an error body, not a token, and is kept as ever.
func TestTokenRefusalKeepsBody(t *testing.T) {
	body := `{"error":"invalid_grant"}`
	e, _ := answered(t, "oauth2/token", 400, body, calls[2].call)
	if string(e.Body) != body || e.Code != "invalid_grant" {
		t.Fatalf("body %q code %q", e.Body, e.Code)
	}
	// Also when it is past the limit.
	e, err := answered(t, "oauth2/token", 400, longAnswer(maxAnswer+1), calls[2].call)
	if !errors.Is(err, ErrAnswerTooLong) || len(e.Body) != maxAnswer {
		t.Fatalf("%d bytes in Body, %.200v", len(e.Body), err)
	}
}

// longAnswer is a JSON object of exactly n bytes.
func longAnswer(n int) string {
	return `{"name":"` + strings.Repeat("a", n-len(`{"name":""}`)) + `"}`
}

// An answer past the limit is told as too long, not as broken JSON.
func TestAnswerTooLong(t *testing.T) {
	info := calls[0]
	for _, status := range []int{200, 500} {
		e, err := answered(t, "info", status, longAnswer(maxAnswer+1), info.call)
		if !errors.Is(err, ErrAnswerTooLong) || errors.Is(err, ErrNotJSON) {
			t.Fatalf("want ErrAnswerTooLong, got %.200v", err)
		}
		want := fmt.Sprintf("csc: info answered HTTP %d with more than %d bytes", status, maxAnswer)
		if err.Error() != want || len(e.Body) != maxAnswer {
			t.Fatalf("text %q, %d bytes in Body", err, len(e.Body))
		}
	}
	// The limit itself is still read.
	s, _ := server(t, map[string]string{"/csc/v2/info": longAnswer(maxAnswer)}, 200)
	out, err := client(s, Specification).Info(context.Background())
	if err != nil || len(out.Name) != maxAnswer-len(`{"name":""}`) {
		t.Fatalf("at the limit: %d, %v", len(out.Name), err)
	}
}

// An empty success is an error in every call, never a result with nothing in it.
func TestEmptyAnswer(t *testing.T) {
	sentinels := map[string]error{
		"info": ErrNotJSON, "credentials/list": ErrNotJSON, "credentials/info": ErrNotJSON,
		"oauth2/pushed_authorize": ErrNoRequestURI, "oauth2/token": ErrNoAccessToken, "signatures/signHash": ErrSignatureCount,
	}
	for _, c := range calls {
		for _, body := range []string{"", " \n"} {
			s, _ := server(t, map[string]string{"/csc/v2/" + c.method: body}, 200)
			if err := c.call(client(s, Specification)); !errors.Is(err, sentinels[c.method]) {
				t.Errorf("%s %q: want %v, got %v", c.method, body, sentinels[c.method], err)
			}
		}
	}
	// signHash with nothing to count the answer against.
	for name, r := range map[string]SignHashRequest{
		"asynchronous": {OperationMode: "A", Hashes: [][]byte{{1}}},
		"no hashes":    {},
	} {
		e, err := answered(t, "signatures/signHash", 200, "", func(c *Client) error {
			_, err := c.SignHash(context.Background(), "t", r)
			return err
		})
		var syntax *json.SyntaxError
		if !errors.Is(err, ErrNotJSON) || !errors.As(err, &syntax) || len(e.Body) != 0 {
			t.Errorf("%s: %v", name, err)
		}
		if want := "csc: signatures/signHash answered HTTP 200 with an empty body"; err.Error() != want {
			t.Errorf("%s: text %q", name, err)
		}
	}
}

func TestSignatureEmpty(t *testing.T) {
	for _, s := range []string{"", " ", "\r\n"} {
		if got, err := signature(s); err == nil || got != nil {
			t.Errorf("%q: want a refusal and no bytes, got %x %v", s, got, err)
		}
	}
}
