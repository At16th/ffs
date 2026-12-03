package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/yaronf/httpsign"
)

func init() { gin.SetMode(gin.TestMode) }

func parseJWKS(b []byte) (map[string]ed25519.PublicKey, error) {
	var set struct {
		Keys []struct{ Kid, X string }
	}
	if err := json.Unmarshal(b, &set); err != nil {
		return nil, err
	}
	keys := map[string]ed25519.PublicKey{}
	for _, k := range set.Keys {
		x, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil {
			return nil, err
		}
		keys[k.Kid] = x
	}
	return keys, nil
}

// verify is a minimal client-side check of a live response; the full
// contract is tested in internal/server.
func verify(res *http.Response, req *http.Request, body []byte, keys map[string]ed25519.PublicKey) error {
	d, err := httpsign.ResponseDetails("ffs", res)
	if err != nil {
		return err
	}
	if d.KeyID == nil || keys[*d.KeyID] == nil {
		return errors.New("unknown keyid")
	}
	rc := io.NopCloser(bytes.NewReader(body))
	if err := httpsign.ValidateContentDigestHeader(res.Header.Values("Content-Digest"), &rc, []string{httpsign.DigestSha256}); err != nil {
		return err
	}
	fields := *httpsign.NewFields().
		AddHeaders("@status", "content-type", "content-digest").
		AddHeaderExt("@method", false, false, true, false).
		AddHeaderExt("@path", false, false, true, false).
		AddHeaderExt("@query", false, false, true, false)
	v, err := httpsign.NewEd25519Verifier(keys[*d.KeyID], httpsign.NewVerifyConfig().SetKeyID(*d.KeyID), fields)
	if err != nil {
		return err
	}
	res.Body = io.NopCloser(bytes.NewReader(body))
	return httpsign.VerifyResponse("ffs", *v, res, req)
}
