package auth

import (
	"testing"

	"github.com/google/uuid"
	"nadamu/dyatel/internal/store"
)

// TestRoleOnOwner pins the only relation a host has: its owner manages it and
// everybody else sees nothing.
func TestRoleOnOwner(t *testing.T) {
	me := uuid.New()
	other := uuid.New()
	h := store.Host{OwnerID: me}

	owner := Identity{User: &store.User{ID: me}}
	if got := owner.RoleOn(h); got != roleOwner {
		t.Fatalf("owner role = %q, want %q", got, roleOwner)
	}
	guest := Identity{User: &store.User{ID: other}}
	if got := guest.RoleOn(h); got != "" {
		t.Fatalf("stranger role = %q, want empty", got)
	}
	if got := guest.CanSeeHost(h); got {
		t.Fatal("stranger must not see the host")
	}
	admin := Identity{User: &store.User{ID: other}, IsAdmin: true}
	if got := admin.RoleOn(h); got != roleAdmin {
		t.Fatalf("admin role = %q, want %q", got, roleAdmin)
	}
}
