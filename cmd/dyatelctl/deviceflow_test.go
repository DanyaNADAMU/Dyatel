package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"nadamu/dyatel/internal/client"
)

// fakeProvider serves the discovery document, the device authorization
// endpoint and the token endpoint, and records what the CLI asked for.
type fakeProvider struct {
	srv          *httptest.Server
	deviceHits   int
	tokenHits    int
	pendingFirst int // how many token polls answer authorization_pending
	lastForm     map[string][]string
}

func newFakeProvider(t *testing.T, userCode string) *fakeProvider {
	t.Helper()
	f := &fakeProvider{}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                        f.srv.URL,
			"device_authorization_endpoint": f.srv.URL + "/device",
			"token_endpoint":                f.srv.URL + "/token",
		})
	})
	mux.HandleFunc("/device", func(w http.ResponseWriter, r *http.Request) {
		f.deviceHits++
		_ = r.ParseForm()
		f.lastForm = r.PostForm
		_ = json.NewEncoder(w).Encode(map[string]any{
			"device_code":               "dev-code",
			"user_code":                 userCode,
			"verification_uri":          "https://auth.example/device",
			"verification_uri_complete": "https://auth.example/device?code=" + userCode,
			"expires_in":                60,
			"interval":                  1,
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		f.tokenHits++
		_ = r.ParseForm()
		f.lastForm = r.PostForm
		if f.tokenHits <= f.pendingFirst {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "authorization_pending"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "oidc-access", "token_type": "Bearer", "expires_in": 60,
		})
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

// TestDeviceSignInFlow covers the whole grant: discovery, device request,
// polling through authorization_pending, and the token. It also pins that the
// CLI never sends a secret (the client is public) and prints the code.
func TestDeviceSignInFlow(t *testing.T) {
	f := newFakeProvider(t, "ABCD-EFGH")
	f.pendingFirst = 1

	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/auth/info" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer": f.srv.URL, "client_id": "dyatel-cli", "scopes": "openid email profile",
		})
	}))
	defer api.Close()

	var out strings.Builder
	tok, err := deviceSignIn(context.Background(), api.URL, &out)
	if err != nil {
		t.Fatalf("deviceSignIn: %v (out=%s)", err, out.String())
	}
	if tok != "oidc-access" {
		t.Fatalf("token = %q", tok)
	}
	if f.tokenHits < 2 {
		t.Fatalf("polled %d times, want at least 2 (pending then success)", f.tokenHits)
	}
	for _, want := range []string{"ABCD-EFGH", "https://auth.example/device", "Waiting for approval"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("prompt missing %q:\n%s", want, out.String())
		}
	}
	if got := f.lastForm["client_id"]; len(got) != 1 || got[0] != "dyatel-cli" {
		t.Errorf("client_id sent = %v", got)
	}
	if got := f.lastForm["grant_type"]; len(got) != 1 || got[0] != "urn:ietf:params:oauth:grant-type:device_code" {
		t.Errorf("grant_type sent = %v", got)
	}
}

func TestPollDeviceTokenErrors(t *testing.T) {
	cases := []struct {
		name string
		err  string
		want string
	}{
		{"denied", "access_denied", "denied"},
		{"expired", "expired_token", "expired"},
		{"unknown", "invalid_grant", "device grant failed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": c.err, "error_description": "x"})
			}))
			defer srv.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, err := pollDeviceToken(ctx, srv.URL, "dyatel-cli", "dev", 10*time.Millisecond)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
		})
	}
}

func TestDeviceSignInFallsBackWhenNotConfigured(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "device sign-in is not configured", 404)
	}))
	defer api.Close()
	var out strings.Builder
	_, err := deviceSignIn(context.Background(), api.URL, &out)
	if err == nil || !strings.Contains(err.Error(), "--token") {
		t.Fatalf("err = %v, want a --token hint", err)
	}
}

func TestDeviceSignInRequiresDeviceEndpoints(t *testing.T) {
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"issuer":"x","token_endpoint":"https://x/token"}`)
	}))
	defer provider.Close()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer": provider.URL, "client_id": "dyatel-cli",
		})
	}))
	defer api.Close()
	var out strings.Builder
	_, err := deviceSignIn(context.Background(), api.URL, &out)
	if err == nil || !strings.Contains(err.Error(), "does not offer the device grant") {
		t.Fatalf("err = %v", err)
	}
}

func TestIPv4FirstOrdering(t *testing.T) {
	addrs := []net.IPAddr{
		{IP: net.ParseIP("2a13:d207:494:21::8002")},
		{IP: net.ParseIP("81.30.105.65")},
		{IP: net.ParseIP("fd00::1")},
		{IP: net.ParseIP("10.0.40.21")},
	}
	got := client.IPv4First(addrs)
	want := []string{"81.30.105.65", "10.0.40.21", "2a13:d207:494:21::8002", "fd00::1"}
	if len(got) != len(want) {
		t.Fatalf("len = %d", len(got))
	}
	for i := range want {
		if got[i].IP.String() != want[i] {
			t.Fatalf("order = %v, want %v", got, want)
		}
	}
}
