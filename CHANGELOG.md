# Changelog

All notable changes to this library are recorded here, newest first. Versions are git tags; the
library follows semantic versioning once it reaches `v1.0.0`.

## v0.3.0

Fixes at the edges of the protocol. No change is needed to build against this version; read the first points if your code looks at errors from the client, or relies on an empty answer succeeding.

- **A 2xx answer that is not JSON keeps its status and body.** The error matches the new `ErrNotJSON` and is an `*Error`; for every call but `oauth2/token` it also wraps the `encoding/json` error and has the answer in `Body`. A token answer may hold a token, so for that call neither the body nor the JSON error is kept. The text changed: it names the status and no longer quotes the JSON error.
- **An answer longer than 8 MiB is refused as too long,** with the new `ErrAnswerTooLong` in an `*Error`, not as broken JSON. `Body` holds the part that was read (nothing for a 2xx token answer).
- **An empty 2xx answer is no longer a success for `Info`, `CredentialsList`, `CredentialsInfo`,** or for `SignHash` in asynchronous mode or with no hashes. They returned a result with nothing in it and now return `ErrNotJSON`. `PushedAuthorize`, `Token` and a synchronous `SignHash` report it as before (`ErrNoRequestURI`, `ErrNoAccessToken`, `ErrSignatureCount`).
- **`SignHashResponse.Signature` refuses an empty text,** which it answered with no bytes and no error.
- **`lvrtc.Bound` reads an echoed digest in all four Base64 forms** and compares bytes. It accepted padded standard and unpadded URL-safe only.
- **A pushed authorisation that succeeds without `request_uri` says so.** The error now matches the new `ErrNoRequestURI` (with `errors.Is`) and is still an `*Error`. Its `Status` is the status the service answered, such as 201, where it was always 200; its `Body` is the service's own answer, where it was a fixed sentence; `Code` and `Description` are filled when the answer carries `error` members. The text of the error no longer says "non-JSON body" and never includes the answer. If you recognised this case by status 200, by the old `Body` or by the text, use `errors.Is(err, csc.ErrNoRequestURI)`. `Error` gained an `Unwrap` method and an unexported field, so an unkeyed `csc.Error{…}` literal no longer compiles.
- **`SignHashResponse.Signature` reads base64 and base64url, each with or without padding.** Standard Base64 without padding and base64url with padding were refused before. Text that is none of these is still refused, now with no bytes beside the error; the underlying `base64.CorruptInputError` is wrapped, so match it with `errors.As`.
- **Trailing slashes on `BaseURI` and `OAuthBase` are ignored for every call.** `Info`, `CredentialsList`, `CredentialsInfo` and `SignHash` used to send `//` in the path when `BaseURI` ended in a slash, and more than one slash was not removed anywhere.
- **The package documentation names `AuthorizeURLClassic`** as the classic entry.

## v0.2.4

**Requires Go 1.27.5** (was 1.27.4), so a consumer on an older toolchain will not build this version. No source change and no dependency change: every exported symbol, signature and behaviour is as in v0.2.3.

## v0.2.3

**Requires Go 1.27.4** (was 1.27.3), so a consumer on an older toolchain will not build this version. No source change and no dependency change: every exported symbol, signature and behaviour is as in v0.2.2.

## v0.2.2

No library code changed. The module now requires Go 1.27.3 (was 1.27.2); CI follows the version
in `go.mod`.

## v0.2.1

A security release with one thing to act on: **this library now needs Go 1.27.2**. No library code
changed since v0.2.0, so nothing it does behaves differently.

### Changed

- **The module declares `go 1.27.2`** (was `1.27.0`). Go 1.27.2 fixes standard-library
  vulnerabilities that this library's code reaches under 1.27.0. `govulncheck` found eight it calls before the move and none after it: GO-2026-6603, -6605, -6607,
  -6608, -6610, -6611, -6613 and -6617, in `net/http`, `crypto/tls`, `net/textproto` and
  `mime/multipart`. Raise your own module's `go` directive to `1.27.2`; from there the go command
  downloads and uses that toolchain by itself. CI that reads `go-version-file: go.mod` follows with
  no workflow edit.

  This library still has **no module dependencies at all**.

### Notes

- **CI's linter moved to golangci-lint v2.14.0** (was v2.13.1). The earlier release cannot read Go 1.27.2's
  compiled standard library and stops before linting anything. No code changed with it.

- The gate is green on Go 1.27.2: `go mod verify`, `go mod tidy -diff`, build, vet, `gofmt`,
  golangci-lint v2.14.0, `go test -race` with **0 races**, and the fuzz target for 30 seconds with
  no failing input; `govulncheck` reports nothing this library calls.

## v0.2.0

The `lvrtc` profile now describes what the eParaksts CSC service **does**, measured end to end on its
pre-production instance (a real eID card and eID Scan, a signed document validated by the provider),
rather than what its integration guide says. The core gains the checks a signing application owes around
`signHash`. Nothing existing was removed or renamed; one value changed.

### Added

- **`Credential.CheckSigning(numSignatures, at)`** — refuses a credential whose key is not enabled, whose
  certificate the service reports as not valid, whose `multisign` is lower than the signatures asked for,
  or whose certificate is not valid at the moment `at`. Pass a moment in the future when a second
  authorization is still to come.
- **`Credential.SignAlgoFor(hashAlgorithmOID)`** — the `signAlgo` for `signHash`, chosen from the
  credential's own `key/algo` list: the algorithm that names the digest when one is listed, otherwise the
  bare key algorithm, with the digest then carried by `hashAlgorithmOID`.
- **`VerifySignature(cert, signAlgo, hashAlgorithmOID, digest, signature)`** — checks a returned value
  is a signature by the credential's key over the digest that was sent. ECDSA is accepted DER-encoded or
  as raw r‖s; RSA is PKCS #1 v1.5; anything else is reported as unsupported, never as valid.
- **`Credential.Certificate()`** (the parsed end-entity certificate), **`DigestLength(oid)`**, and the OID
  constants for SHA-256/384/512 and the ECDSA and RSA signature algorithms built on them.
- **`lvrtc.CredentialLifetime`** (15 minutes) and the **error codes** the service answers with
  (`invalid_authorization_details`, `invalidSad`, `invalidCredentialId`,
  `InsufficientPrivilegesException`).

```go
cred, _ := c.CredentialsInfo(ctx, tok.AccessToken, csc.CredentialsInfoRequest{CredentialID: tok.CredentialID, Certificates: csc.CertificatesSingle})
if err := cred.CheckSigning(len(digests), time.Now().Add(2*time.Minute)); err != nil { /* start again later */ }
algo, _ := cred.SignAlgoFor(csc.OIDSHA384) // "1.2.840.10045.4.3.3" for the provider's P-384 key
// … the second authorization, then signHash with SignAlgo: algo …
cert, _ := cred.Certificate()
err := csc.VerifySignature(cert, algo, csc.OIDSHA384, digests[0], sig)
```

### Changed

- **`lvrtc.Profile.TokenLifetime` is 600 s** (was 120 s, the guide's figure): both token responses say
  `expires_in` 600. The value is informational, as before; `TokenResponse.ExpiresAt` reads what the
  service returns.
- `lvrtc.HashAlgorithmOIDSHA384` and `lvrtc.SignAlgoECDSASHA384` are now the core's constants; the values
  are the same.

### What the measurements settled (the `lvrtc` package comment carries them)

- The authorize `hashes` are standard Base64 only; base64url is refused before the person sees a login.
- A short-term credential is **reused** inside its 15 minutes, which count from its first registration,
  so a second signing in that window can meet a certificate close to expiry — `CheckSigning` is the guard.
- The sign token is single-use, and a **refused `signHash` spends it**: never retry on the same token.
- Signatures are DER ECDSA over P-384 and verify against the credential's certificate.

## v0.1.1

No library code changed since v0.1.0, so nothing this library does behaves differently. There is
one thing to act on before you bump: **it now needs Go 1.27**.

### Changed

- **The module declares `go 1.27.0`** (was `1.26.6`), so your own module has to be on Go 1.27
  before it can build against this one. A dependency's `go` line does **not** make the go command
  fetch a newer toolchain for you — measured both ways: a consumer whose own `go` directive is
  lower stops with a `requires go >= 1.27.0 (running go 1.26.6)` error, and it stops there with
  `GOTOOLCHAIN` on its `auto` default just as it does under `local`. Raise your own `go` directive
  to `1.27.0` first; from there the go command downloads and uses the 1.27 toolchain by itself, so
  nobody has to install Go by hand. CI that reads `go-version-file: go.mod` follows the bump with
  no workflow edit — a workflow naming a Go version in the YAML needs that line changed.

  This library still has **no module dependencies at all**: the standard library is the whole
  dependency surface, as it has been since v0.1.0.

### Notes

- The gate is green on Go 1.27: `go mod verify`, `go mod tidy -diff`, build, vet, `gofmt`, and
  `go test -race` across both packages with **0 races**; `govulncheck` finds nothing.

## v0.1.0

Initial code.
