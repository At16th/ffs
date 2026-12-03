package server

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/yaronf/httpsign"
)

func init() { gin.SetMode(gin.TestMode) }

// ParseJWKSet returns the Ed25519 keys of a JWKS by key id.
func ParseJWKSet(b []byte) (map[string]ed25519.PublicKey, error) {
	var set JWKSet
	if err := json.Unmarshal(b, &set); err != nil {
		return nil, err
	}
	out := map[string]ed25519.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "OKP" || k.Crv != "Ed25519" {
			continue
		}
		x, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("key %q: bad x", k.Kid)
		}
		out[k.Kid] = ed25519.PublicKey(x)
	}
	if len(out) == 0 {
		return nil, errors.New("no Ed25519 keys")
	}
	return out, nil
}

// VerifyOptions tune Verify.
type VerifyOptions struct {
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
	now := time.Now()
	if opts.Now != nil {
		now = opts.Now()
	}
	const skew = time.Minute
	if now.Before(details.Created.Add(-skew)) || !now.Before(details.Expires.Add(skew)) {
		return fmt.Errorf("signature valid %v to %v, now is %v", details.Created, details.Expires, now)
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
