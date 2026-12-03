package server

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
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

// VerifyOptions tune Verify.
type VerifyOptions struct {
	// SkipTime disables the created/expires checks, for stored fixtures.
	SkipTime bool
	// Now defaults to time.Now.
	Now func() time.Time
}

// Verify checks a signed ffs response the way a client should: label,
// covered components, alg, keyid, validity window, Content-Digest and the
// ed25519 signature. req is the request the client sent.
func Verify(res *http.Response, req *http.Request, body []byte, keys map[string]ed25519.PublicKey, opts VerifyOptions) error {
	details, err := httpsign.ResponseDetails(SignatureLabel, res)
	if err != nil {
		return err
	}
	if details.Alg != "ed25519" {
		return fmt.Errorf("alg %q, want ed25519", details.Alg)
	}
	if details.KeyID == nil {
		return errors.New("signature has no keyid")
	}
	pub, ok := keys[*details.KeyID]
	if !ok {
		return fmt.Errorf("unknown keyid %q", *details.KeyID)
	}
	if details.Created == nil || details.Expires == nil {
		return errors.New("signature needs created and expires")
	}
	if !opts.SkipTime {
		now := time.Now()
		if opts.Now != nil {
			now = opts.Now()
		}
		const skew = time.Minute
		if now.Before(details.Created.Add(-skew)) || !now.Before(details.Expires.Add(skew)) {
			return fmt.Errorf("signature valid %v to %v, now is %v", details.Created, details.Expires, now)
		}
	}

	rc := io.NopCloser(bytes.NewReader(body))
	if err := httpsign.ValidateContentDigestHeader(res.Header.Values("Content-Digest"), &rc, []string{httpsign.DigestSha256}); err != nil {
		return err
	}

	cfg := httpsign.NewVerifyConfig().
		SetKeyID(*details.KeyID).
		SetAllowedAlgs([]string{"ed25519"}).
		// window checked above with our own clock and skew
		SetVerifyCreated(false).
		SetRejectExpired(false)
	v, err := httpsign.NewEd25519Verifier(pub, cfg, signedFields())
	if err != nil {
		return err
	}
	res.Body = io.NopCloser(bytes.NewReader(body))
	return httpsign.VerifyResponse(SignatureLabel, *v, res, req)
}
