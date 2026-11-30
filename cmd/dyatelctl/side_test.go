package main

import "testing"

// TestSideFlagAcceptsOnlyClient pins the compatibility shim: units written for
// v2 pass --side client, and the invited-consumer side no longer exists, so
// anything else must fail loudly instead of silently serving nothing.
func TestSideFlagAcceptsOnlyClient(t *testing.T) {
	for _, tc := range []struct {
		side    string
		want    string
		wantErr bool
	}{
		{side: "", want: sideClient},
		{side: "client", want: sideClient},
		{side: "consumer", wantErr: true},
		{side: "consumer-side", wantErr: true},
	} {
		if err := upCmd.Flags().Set("side", tc.side); err != nil {
			t.Fatal(err)
		}
		got, err := resolveSide(upCmd)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("--side %q must be rejected, got %q", tc.side, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("--side %q: %v", tc.side, err)
		}
		if got != tc.want {
			t.Fatalf("--side %q = %q, want %q", tc.side, got, tc.want)
		}
	}
	_ = upCmd.Flags().Set("side", "")
}
