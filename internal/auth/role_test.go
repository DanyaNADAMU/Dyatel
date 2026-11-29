package auth

import (
	"testing"

	"github.com/google/uuid"

	"nadamu/dyatel/internal/store"
)

// TestRoleOnPrefersOwner pins the single-owner reading (migration 0005): when
// owner and consumer are the same user, the panel must show the management
// form, so the role has to be "owner" and never "consumer".
func TestRoleOnPrefersOwner(t *testing.T) {
	me := uuid.New()
	h := store.Host{OwnerID: me, ConsumerID: me}
	id := Identity{User: &store.User{ID: me}, AuthMethod: "oidc"}
	if got := id.RoleOn(h); got != roleOwner {
		t.Fatalf("self-consumed host role = %q, want %q", got, roleOwner)
	}

	other := uuid.New()
	h.ConsumerID = other
	if got := id.RoleOn(h); got != roleOwner {
		t.Fatalf("owner on invited host = %q, want %q", got, roleOwner)
	}
	guest := Identity{User: &store.User{ID: other}, AuthMethod: "oidc"}
	if got := guest.RoleOn(h); got != roleConsumer {
		t.Fatalf("invited user role = %q, want %q", got, roleConsumer)
	}
	stranger := Identity{User: &store.User{ID: uuid.New()}, AuthMethod: "oidc"}
	if got := stranger.RoleOn(h); got != "" {
		t.Fatalf("stranger role = %q, want none", got)
	}
}
