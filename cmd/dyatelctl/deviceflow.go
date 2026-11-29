package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// deviceHTTP prefers IPv4. On dual-stack hosts an AAAA address can accept the
// TCP connection while TLS never completes (the service is only bound on
// IPv4), and Go's Happy Eyeballs only races connects -- once the IPv6 socket
// connects, the handshake timeout is final. curl users never see this because
// curl retries the next address; machines running setup should not have to
// care which address family their provider advertises.
var deviceHTTP = &http.Client{
	Timeout: 45 * time.Second,
	Transport: &http.Transport{
		DialContext:           dialIPv4First,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
	},
}

func dialIPv4First(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, ip := range ipv4First(addrs) {
		d := net.Dialer{Timeout: 10 * time.Second}
		conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip.IP.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no addresses for %s", host)
	}
	return nil, lastErr
}

// ipv4First keeps the resolver order inside each family but moves every IPv4
// address ahead of every IPv6 one.
func ipv4First(addrs []net.IPAddr) []net.IPAddr {
	out := make([]net.IPAddr, 0, len(addrs))
	for _, a := range addrs {
		if a.IP.To4() != nil {
			out = append(out, a)
		}
	}
	for _, a := range addrs {
		if a.IP.To4() == nil {
			out = append(out, a)
		}
	}
	return out
}

// Device authorization grant (RFC 8628) for machines without a browser.
//
// `dyatelctl setup` already knows how to create a host and narrow the token;
// the only missing piece was a credential, which meant copying a PAT from the
// panel. The core advertises the Authentik issuer and the dedicated public
// client, the CLI discovers the endpoints from the issuer's metadata, and the
// user approves a short code on a phone. Only a short-lived OIDC access token
// is ever held: it is used to mint the host_read runtime token and dropped.

// authInfo is the core's unauthenticated sign-in metadata.
type authInfo struct {
	Issuer   string `json:"issuer"`
	ClientID string `json:"client_id"`
	Scopes   string `json:"scopes"`
}

// oidcMetadata is the subset of the provider's discovery document we use.
type oidcMetadata struct {
	Issuer                 string `json:"issuer"`
	DeviceAuthorizationURL string `json:"device_authorization_endpoint"`
	TokenURL               string `json:"token_endpoint"`
}

type deviceAuth struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

type tokenResponse struct {
	AccessToken      string `json:"access_token"`
	TokenType        string `json:"token_type"`
	ExpiresIn        int    `json:"expires_in"`
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

// fetchAuthInfo asks the daemon how to sign in. A 404 means the deployment
// has no device-flow client configured, which is not an error the CLI should
// dress up: the caller falls back to --token.
func fetchAuthInfo(ctx context.Context, api string) (authInfo, error) {
	body, err := getJSON(ctx, strings.TrimRight(api, "/")+"/api/v1/auth/info")
	if err != nil {
		return authInfo{}, err
	}
	var info authInfo
	return info, json.Unmarshal(body, &info)
}

func discoverOIDC(ctx context.Context, issuer string) (oidcMetadata, error) {
	var body []byte
	err := retry(ctx, 3, func() error {
		var err error
		body, err = getJSON(ctx, strings.TrimRight(issuer, "/")+"/.well-known/openid-configuration")
		return err
	})
	if err != nil {
		return oidcMetadata{}, fmt.Errorf("discover %s: %w", issuer, err)
	}
	var md oidcMetadata
	if err := json.Unmarshal(body, &md); err != nil {
		return oidcMetadata{}, fmt.Errorf("decode provider metadata: %w", err)
	}
	if md.DeviceAuthorizationURL == "" || md.TokenURL == "" {
		return oidcMetadata{}, fmt.Errorf("provider %s does not offer the device grant", issuer)
	}
	return md, nil
}

func getJSON(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := deviceHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	return body, nil
}

func requestDeviceAuth(ctx context.Context, endpoint, clientID, scopes string) (deviceAuth, error) {
	form := url.Values{"client_id": {clientID}, "scope": {scopes}}
	var out deviceAuth
	err := retry(ctx, 3, func() error {
		out = deviceAuth{}
		return postForm(ctx, endpoint, form, &out)
	})
	if err != nil {
		return deviceAuth{}, err
	}
	if out.DeviceCode == "" || out.UserCode == "" {
		return deviceAuth{}, fmt.Errorf("provider returned no device code")
	}
	return out, nil
}

func postForm(ctx context.Context, endpoint string, form url.Values, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := deviceHTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("%s: %w", resp.Status, err)
	}
	// 400 is how RFC 8628 reports authorization_pending; the caller decides
	// whether that is expected, so the body is always decoded first.
	if resp.StatusCode >= 500 {
		return fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	return nil
}

// retry absorbs a cold provider: the first request after a deploy can lose the
// TLS handshake while the container is still starting.
func retry(ctx context.Context, attempts int, fn func() error) error {
	var err error
	for i := 0; i < attempts; i++ {
		if err = fn(); err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(300*(i+1)) * time.Millisecond):
		}
	}
	return err
}

// pollDeviceToken blocks until the user approves the code, the code expires,
// or the context is cancelled. interval is honoured as a floor and grows on
// slow_down, as the RFC requires.
func pollDeviceToken(ctx context.Context, endpoint, clientID, deviceCode string, interval time.Duration) (string, error) {
	if interval <= 0 {
		interval = 5 * time.Second
	}
	for {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(interval):
		}
		var tr tokenResponse
		form := url.Values{
			"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
			"client_id":   {clientID},
			"device_code": {deviceCode},
		}
		err := postForm(ctx, endpoint, form, &tr)
		if err != nil {
			return "", err
		}
		switch tr.Error {
		case "":
			if tr.AccessToken == "" {
				return "", errors.New("token endpoint returned no access token")
			}
			return tr.AccessToken, nil
		case "authorization_pending":
			continue
		case "slow_down":
			interval += 5 * time.Second
		case "access_denied":
			return "", errors.New("sign-in was denied")
		case "expired_token":
			return "", errors.New("the code expired before it was approved; run setup again")
		default:
			return "", fmt.Errorf("device grant failed: %s %s", tr.Error, tr.ErrorDescription)
		}
	}
}

// deviceSignIn runs the whole grant against api and returns the OIDC access
// token. The access token is deliberately short-lived and never persisted.
func deviceSignIn(ctx context.Context, api string, out io.Writer) (string, error) {
	info, err := fetchAuthInfo(ctx, api)
	if err != nil {
		return "", fmt.Errorf("device sign-in is unavailable (%w); pass --token with a PAT instead", err)
	}
	if info.Issuer == "" || info.ClientID == "" {
		return "", fmt.Errorf("device sign-in is not configured on this server; pass --token with a PAT instead")
	}
	md, err := discoverOIDC(ctx, info.Issuer)
	if err != nil {
		return "", err
	}
	scopes := info.Scopes
	if scopes == "" {
		scopes = "openid email profile"
	}
	da, err := requestDeviceAuth(ctx, md.DeviceAuthorizationURL, info.ClientID, scopes)
	if err != nil {
		return "", err
	}

	fmt.Fprintln(out, "Sign in to approve this machine:")
	fmt.Fprintf(out, "  open:  %s\n", dash(da.VerificationURI))
	fmt.Fprintf(out, "  code:  %s\n", da.UserCode)
	if da.VerificationURIComplete != "" {
		fmt.Fprintf(out, "  or open directly: %s\n", da.VerificationURIComplete)
	}
	fmt.Fprintln(out, "Waiting for approval…")

	timeout := time.Duration(da.ExpiresIn) * time.Second
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return pollDeviceToken(waitCtx, md.TokenURL, info.ClientID, da.DeviceCode, time.Duration(da.Interval)*time.Second)
}
