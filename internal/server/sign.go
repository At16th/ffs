package server

import (
	"bytes"
	"crypto/ed25519"
	"io"
	"net/http"
	"time"

	"github.com/yaronf/httpsign"
)

// SignatureLabel is the label used in Signature-Input and Signature.
const SignatureLabel = "ffs"

// signedFields are the RFC 9421 components every response signature covers.
func signedFields() httpsign.Fields {
	return *httpsign.NewFields().
		AddHeaders("@status", "content-type", "content-digest").
		AddHeaderExt("@method", false, false, true, false).
		AddHeaderExt("@path", false, false, true, false).
		AddHeaderExt("@query", false, false, true, false)
}

// Signer signs responses with one ed25519 key.
type Signer struct {
	key ed25519.PrivateKey
	kid string
}

// NewSigner returns a signer whose keyid is the key's JWK thumbprint.
func NewSigner(key ed25519.PrivateKey) *Signer {
	return &Signer{key: key, kid: KeyID(key.Public().(ed25519.PublicKey))}
}

// KeyID is the keyid parameter this signer puts in signatures.
func (s *Signer) KeyID() string { return s.kid }

// Sign sets Content-Digest, Signature-Input and Signature on h for a
// response to req with the given status and body. Content-Type must already
// be set. The signature expires ttl after it was created.
func (s *Signer) Sign(req *http.Request, status int, h http.Header, body []byte, ttl time.Duration) error {
	rc := io.NopCloser(bytes.NewReader(body))
	digest, err := httpsign.GenerateContentDigestHeader(&rc, []string{httpsign.DigestSha256})
	if err != nil {
		return err
	}
	h.Set("Content-Digest", digest)

	cfg := httpsign.NewSignConfig().SetKeyID(s.kid).SetExpiresAfter(int64(ttl / time.Second))
	signer, err := httpsign.NewEd25519Signer(s.key, cfg, signedFields())
	if err != nil {
		return err
	}
	res := &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(bytes.NewReader(body))}
	sigInput, sig, err := httpsign.SignResponse(SignatureLabel, *signer, res, req)
	if err != nil {
		return err
	}
	h.Set("Signature-Input", sigInput)
	h.Set("Signature", sig)
	return nil
}
