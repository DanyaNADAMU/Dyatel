package main

import (
	"testing"

	"nadamu/dyatel/internal/tunnel"
)

// TestConsumerPeerIsWhatTheConsumerDials pins the consumer topology: the peer
// a consumer dials is the single address its config routes into the tunnel
// (the client), never anything on its own machine.
func TestConsumerPeerIsWhatTheConsumerDials(t *testing.T) {
	for _, tc := range []struct {
		name     string
		allowed  []string
		want     string
		wantFail bool
	}{
		{name: "v4 only", allowed: []string{"10.66.66.25/32"}, want: "10.66.66.25"},
		{name: "dual stack prefers v4", allowed: []string{"fd66:66::25/128", "10.66.66.25/32"}, want: "10.66.66.25"},
		{name: "v6 only", allowed: []string{"fd77:77::25/128"}, want: "fd77:77::25"},
		{name: "no routes", wantFail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := consumerPeer(&tunnel.Config{AllowedIPs: tc.allowed})
			if tc.wantFail {
				if err == nil {
					t.Fatalf("expected an error, got %q", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("consumerPeer = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestSideFlagRejectsUnknownValue makes sure a typo fails before any API call:
// silently falling back to the client path would serve nothing on a consumer.
func TestSideFlagRejectsUnknownValue(t *testing.T) {
	if err := upCmd.Flags().Set("side", "consumer-side"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = upCmd.Flags().Set("side", "client") })

	if _, err := resolveSide(upCmd); err == nil {
		t.Fatal("an unknown --side must be rejected")
	}
}
