package api

import (
	"encoding/json"
	"testing"
)

// TestAuthInfoIsPublicAndMinimal pins the unauthenticated sign-in metadata:
// a machine with no credential must be able to learn the issuer, and the
// endpoint must not leak anything beyond the public client id.
func TestAuthInfoIsPublicAndMinimal(t *testing.T) {
	s := testServer(t)

	// An unconfigured deployment answers 404 so the CLI can fall back to a PAT.
	rec := tokenReq(t, s, "GET", "/api/v1/auth/info", "", nil)
	if rec.Code != 404 {
		t.Fatalf("unconfigured auth/info: got %d, want 404", rec.Code)
	}

	s.cfg.OIDCIssuer = "https://auth.example/application/o/dyatel-cli/"
	s.cfg.OIDCCLIClientID = "dyatel-cli"
	rec = tokenReq(t, s, "GET", "/api/v1/auth/info", "", nil)
	if rec.Code != 200 {
		t.Fatalf("auth/info: got %d: %s", rec.Code, rec.Body)
	}
	var info struct {
		Issuer   string `json:"issuer"`
		ClientID string `json:"client_id"`
		Scopes   string `json:"scopes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &info); err != nil {
		t.Fatal(err)
	}
	if info.Issuer != s.cfg.OIDCIssuer || info.ClientID != "dyatel-cli" || info.Scopes == "" {
		t.Fatalf("auth/info = %+v", info)
	}
}

// TestAuthInfoStaysPublicWhenOnlyOneFieldIsSet: half-configured is the same
// as unconfigured, otherwise the CLI would follow a broken issuer.
func TestAuthInfoStaysPublicWhenOnlyOneFieldIsSet(t *testing.T) {
	s := testServer(t)
	s.cfg.OIDCIssuer = "https://auth.example/application/o/dyatel-cli/"
	rec := tokenReq(t, s, "GET", "/api/v1/auth/info", "", nil)
	if rec.Code != 404 {
		t.Fatalf("half-configured auth/info: got %d, want 404", rec.Code)
	}
}
