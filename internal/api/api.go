package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"nadamu/dyatel/internal/auth"
	"nadamu/dyatel/internal/config"
	"nadamu/dyatel/internal/pool"
	"nadamu/dyatel/internal/reconcile"
	"nadamu/dyatel/internal/store"
	"nadamu/dyatel/internal/transport/wireguard"
	"nadamu/dyatel/internal/transport/xrayvless"
)

type Server struct {
	cfg *config.Config
	st  *store.Store
	au  *auth.Authenticator
	al  *pool.Allocator
	wg  *wireguard.WG
	xr  *xrayvless.Xray
	rc  *reconcile.Reconciler
}

func New(cfg *config.Config, st *store.Store, rc *reconcile.Reconciler) *Server {
	au := auth.New(cfg, st)
	return &Server{cfg: cfg, st: st, au: au, al: pool.New(cfg, st),
		wg: wireguard.New(cfg), xr: xrayvless.New(cfg), rc: rc}
}

func (s *Server) Router() http.Handler {
	r := chi.NewRouter()
	r.Route("/api/v1", func(r chi.Router) {
		// Public on purpose: the CLI needs the issuer before it has any
		// credential at all. It leaks only the public client id and issuer.
		r.Get("/auth/info", s.authInfo)
		r.Group(func(r chi.Router) {
			r.Use(s.authMW)
			// Scope guard sits directly after authentication: a host_read token
			// must be rejected before any handler can act on a broader path.
			r.Use(s.hostScopeMW)
			r.Get("/me", s.me)
			r.Get("/status", s.status)
			r.Post("/reconcile", s.triggerReconcile)
			r.Get("/users", s.listUsers)
			r.Get("/events", s.listEvents)
			r.Route("/tokens", func(r chi.Router) {
				r.Post("/", s.createToken)
				r.Get("/", s.listTokens)
				r.Delete("/{id}", s.revokeToken)
			})
			r.Route("/hosts", func(r chi.Router) {
				r.Post("/", s.createHost)
				r.Get("/", s.listHosts)
				r.Route("/{id}", func(r chi.Router) {
					r.Get("/", s.getHost)
					r.Patch("/", s.patchHost)
					r.Delete("/", s.deleteHost)
					r.Post("/consumer-key", s.registerConsumerKey)
					r.Post("/state", s.setState)
					r.Get("/config/client", s.clientConfig)
					r.Get("/config/consumer", s.consumerConfig)
					r.Get("/dns", s.listHostDNS)
					r.Post("/dns", s.upsertHostDNS)
					r.Delete("/dns", s.deleteHostDNS)
					r.Route("/forwards", func(r chi.Router) {
						r.Post("/", s.createForward)
						r.Get("/", s.listForwards)
						r.Delete("/{fid}", s.deleteForward)
					})
				})
			})
			r.Route("/forwards/{fid}", func(r chi.Router) {
				r.Post("/dns", s.upsertForwardDNS)
				r.Delete("/dns", s.deleteForwardDNS)
			})
		})
	})
	return r
}

// authInfo advertises the device-grant sign-in. Unauthenticated by design: a
// machine with no credential must be able to learn where to get one. A
// deployment without a device client answers 404 and the CLI falls back to
// --token, so this never weakens an older setup.
func (s *Server) authInfo(w http.ResponseWriter, r *http.Request) {
	if s.cfg.OIDCIssuer == "" || s.cfg.OIDCCLIClientID == "" {
		http.Error(w, "device sign-in is not configured; pass --token with a PAT", http.StatusNotFound)
		return
	}
	writeJSON(w, map[string]any{
		"issuer":    s.cfg.OIDCIssuer,
		"client_id": s.cfg.OIDCCLIClientID,
		"scopes":    "openid email profile",
	})
}

func (s *Server) authMW(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := s.au.Authenticate(r)
		if err != nil {
			http.Error(w, "401: "+err.Error(), http.StatusUnauthorized)
			return
		}
		if id.User == nil {
			http.Error(w, "401: unauthenticated", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r.WithContext(auth.WithIdentity(r.Context(), id)))
	})
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	id := auth.From(r.Context())
	writeJSON(w, map[string]any{
		"id": id.User.ID, "sub": id.User.AuthentikSub,
		"name": id.User.DisplayName, "is_admin": id.IsAdmin,
		"auth": id.AuthMethod, "scope": id.ScopeName(), "host_id": id.HostID,
	})
}

// hostScopeMW is the read-only cage around a host_read token. The token exists
// so a client machine can fetch its own config and forwards; anything else is
// a privilege it must not have, and enumerating the allowed shapes here keeps
// every handler free of scope checks.
func (s *Server) hostScopeMW(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := auth.From(r.Context())
		if !id.IsHostScoped() {
			next.ServeHTTP(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "403: token scope (host_read) is read-only", http.StatusForbidden)
			return
		}
		if !hostScopedPathAllowed(r.URL.Path, id.HostID.String()) {
			http.Error(w, "403: token scope (host_read) is bound to one host", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// hostScopedPathAllowed is the exact allowlist for a host_read credential.
// Paths are matched after the /api/v1 mount; the host segment must equal the
// token's binding, so a sibling host is indistinguishable from a missing one.
func hostScopedPathAllowed(path, hostID string) bool {
	path = strings.TrimSuffix(path, "/")
	switch path {
	case "/api/v1/me", "/api/v1/hosts":
		return true
	}
	rest, ok := strings.CutPrefix(path, "/api/v1/hosts/")
	if !ok {
		return false
	}
	parts := strings.Split(rest, "/")
	if parts[0] != hostID {
		return false
	}
	if len(parts) == 1 {
		return true // GET /hosts/{id}
	}
	switch strings.Join(parts[1:], "/") {
	case "config/client", "config/consumer", "forwards":
		return true
	}
	return false
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	id := auth.From(r.Context())
	if !id.IsAdmin {
		http.Error(w, "403", http.StatusForbidden)
		return
	}
	writeJSON(w, s.rc.Status(r.Context()))
}

// triggerReconcile runs the loop now instead of waiting for the next tick:
// the CLI and the panel both want "I changed state, show me drift now".
func (s *Server) triggerReconcile(w http.ResponseWriter, r *http.Request) {
	s.rc.Trigger()
	writeJSON(w, map[string]bool{"reconcile_queued": true})
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	// Invitations need a human-readable directory: the panel used to demand
	// a raw UUID, which no operator can know by heart.
	us, err := s.st.Users(r.Context(), r.URL.Query().Get("q"))
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	writeJSON(w, us)
}

func (s *Server) listEvents(w http.ResponseWriter, r *http.Request) {
	id := auth.From(r.Context())
	limit := 100
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}
	// Admins read the full log (moderation); everyone else sees only their
	// own trail — other users' actions are none of their business.
	var scope *uuid.UUID
	if !id.IsAdmin {
		uid := id.User.ID
		scope = &uid
	}
	evs, err := s.st.Events(r.Context(), scope, limit)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	writeJSON(w, evs)
}

func (s *Server) createToken(w http.ResponseWriter, r *http.Request) {
	id := auth.From(r.Context())
	var in struct {
		Label  string `json:"label"`
		Scope  string `json:"scope"`
		HostID string `json:"host_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || strings.TrimSpace(in.Label) == "" {
		http.Error(w, "label required", 400)
		return
	}
	scope := strings.TrimSpace(in.Scope)
	if scope == "" {
		scope = store.TokenScopeFull
	}
	if scope != store.TokenScopeFull && scope != store.TokenScopeHostRead {
		http.Error(w, "unknown scope (want full or host_read)", http.StatusBadRequest)
		return
	}
	var hostID *uuid.UUID
	switch scope {
	case store.TokenScopeFull:
		if in.HostID != "" {
			http.Error(w, "scope full takes no host_id", http.StatusBadRequest)
			return
		}
	case store.TokenScopeHostRead:
		hid, err := uuid.Parse(in.HostID)
		if err != nil {
			http.Error(w, "scope host_read needs a valid host_id", http.StatusBadRequest)
			return
		}
		// The binding must be a host the caller can already see: minting a
		// scoped token is the act of narrowing, never of widening, so only
		// the owner, the consumer or an admin may narrow to this host.
		h, err := s.st.Host(r.Context(), hid)
		if err != nil {
			http.Error(w, "404: no such host", http.StatusNotFound)
			return
		}
		if !id.CanSeeHost(*h) {
			http.Error(w, "403: host not visible to this credential", http.StatusForbidden)
			return
		}
		hostID = &hid
	}
	// The plaintext secret leaves the server exactly once, here. Only its
	// digest is persisted, so a database dump cannot mint a working token.
	secret := auth.NewToken()
	t, err := s.st.CreateToken(r.Context(), id.User.ID, in.Label, scope, hostID, auth.HashToken(secret))
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	detail := map[string]string{"label": in.Label, "scope": scope}
	if hostID != nil {
		detail["host_id"] = hostID.String()
	}
	_ = s.st.Event(r.Context(), id.User.ID, id.AuthMethod, "token.create", "token", t.ID.String(),
		mustMarshal(detail))
	writeJSON(w, struct {
		*store.Token
		Secret string `json:"token"`
	}{t, secret})
}

func (s *Server) listTokens(w http.ResponseWriter, r *http.Request) {
	id := auth.From(r.Context())
	ts, err := s.st.TokensByUser(r.Context(), id.User.ID)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	writeJSON(w, ts)
}

func (s *Server) revokeToken(w http.ResponseWriter, r *http.Request) {
	id := auth.From(r.Context())
	tid, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		http.Error(w, "bad id", 400)
		return
	}
	if err := s.st.RevokeToken(r.Context(), id.User.ID, tid); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			http.Error(w, "404", http.StatusNotFound)
			return
		}
		http.Error(w, err.Error(), 500)
		return
	}
	_ = s.st.Event(r.Context(), id.User.ID, id.AuthMethod, "token.revoke", "token", tid.String(), []byte(`{}`))
	w.WriteHeader(204)
}

func (s *Server) listHosts(w http.ResponseWriter, r *http.Request) {
	id := auth.From(r.Context())
	// Non-nil slice so the response encodes as [] rather than null; clients
	// (dyatelctl, panel) expect a list even when the caller owns nothing.
	// pgx scans zero rows into a nil slice, so keep the empty default.
	hosts := []store.Host{}
	// A host_read token resolves its host by name through this endpoint even
	// before a local cache exists, so it must see exactly its own row.
	if id.IsHostScoped() {
		h, err := s.st.Host(r.Context(), *id.HostID)
		if err != nil {
			writeJSON(w, hosts)
			return
		}
		if !id.CanSeeHost(*h) {
			writeJSON(w, hosts)
			return
		}
		h.GWPrivateKey = ""
		h.WGPreSharedKey = ""
		writeJSON(w, []store.Host{*h})
		return
	}
	var err error
	if id.IsAdmin {
		hosts, err = s.st.Hosts(r.Context())
	} else {
		hosts, err = s.st.HostsByUser(r.Context(), id.User.ID)
	}
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if hosts == nil {
		hosts = []store.Host{}
	}
	for i := range hosts {
		hosts[i].GWPrivateKey = ""
		hosts[i].WGPreSharedKey = ""
	}
	writeJSON(w, hosts)
}

func (s *Server) getHost(w http.ResponseWriter, r *http.Request) {
	h, ok := s.hostFromURL(w, r)
	if !ok {
		return
	}
	h.GWPrivateKey = ""
	h.WGPreSharedKey = ""
	writeJSON(w, h)
}

func (s *Server) createHost(w http.ResponseWriter, r *http.Request) {
	id := auth.From(r.Context())
	var in struct {
		Name       string          `json:"name"`
		PublicKey  string          `json:"wg_public_key"` // proxer BYOK
		Transport  string          `json:"transport"`
		ConsumerID string          `json:"consumer_id"` // invitation
		Keepalive  int             `json:"keepalive"`
		Params     json.RawMessage `json:"params"` // transport-specific (awg obfuscation)
		// Node selects which gateway reconciles the host. Empty means "this
		// daemon"; naming another node is an admin action (it lets the single
		// management surface place hosts without hopping between panels).
		Node string `json:"node"`
		// Pinned addressing: operators keep memorable numbers (66.6, 6666)
		// instead of first-fit luck. Validated against the node's pool.
		PreferredIPv4 string `json:"preferred_ipv4"`
		PreferredIPv6 string `json:"preferred_ipv6"`
		PreferredPort int    `json:"preferred_port"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "bad json", 400)
		return
	}
	if in.Name == "" || !validName(in.Name) {
		http.Error(w, "bad name (a-z0-9-)", 400)
		return
	}
	if in.Transport == "" {
		// AmneziaWG is the default: plain WireGuard UDP is filtered on
		// several RU routes, so the obfuscated fork is the safer default.
		in.Transport = "amneziawg"
	}
	var params []byte
	switch in.Transport {
	case "wireguard":
		// plain wireguard has no extra knobs today
	case "amneziawg":
		// validate early so bad ranges fail at create, not at reconcile
		if _, err := wireguard.ParseAWGParams(in.Params); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if len(in.Params) > 0 {
			params = in.Params
		}
	case "xray-vless":
		// the VLESS uuid is a pair-shared credential like the PSK, so the
		// core generates it when the owner did not supply one
		injected, err := xrayvless.InjectUUID(in.Params)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		// validate early (sni/proxer_endpoint required, no reality) so bad
		// params fail at create, not at reconcile
		if _, err := xrayvless.ParseXrayParams(injected); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		params = injected
	default:
		http.Error(w, "unknown transport", 400)
		return
	}
	// Consumer is always an invitation target: must exist and differ from owner
	// (DB CHECK owner_id <> consumer_id). Self-hosting both roles = two records.
	// Consumer is optional: an empty consumer_id means "no invited guest", and
	// the host is registered with its owner as the consumer (migration 0005).
	// The row keeps a real user reference, so directory joins and visibility
	// queries stay uniform; role resolution already prefers owner.
	consumer := id.User.ID
	if in.ConsumerID != "" {
		c, err := uuid.Parse(in.ConsumerID)
		if err != nil {
			http.Error(w, "bad consumer_id", 400)
			return
		}
		if _, err := s.st.UserByID(r.Context(), c); err != nil {
			http.Error(w, "unknown consumer", 404)
			return
		}
		consumer = c
	}
	targetNode := s.cfg.Node
	if in.Node != "" && in.Node != s.cfg.Node {
		if !id.IsAdmin {
			http.Error(w, "403: only an admin may place a host on another node", http.StatusForbidden)
			return
		}
		targetNode = in.Node
	}
	// The interface name is the host name next to a transport prefix inside the
	// kernel's 15-character namespace, so two long names can collapse onto one
	// interface. Refuse that here: the allocation below would otherwise succeed
	// and the second host would come up dead with only a reconcile error.
	existing, err := s.st.HostsByNode(r.Context(), s.cfg.Node)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if clash := interfaceClash(existing, in.Name, in.Transport); clash != "" {
		http.Error(w, clash, http.StatusConflict)
		return
	}

	// transport port + tunnel IPs (per node, per transport)
	port, err := s.al.HostPort(r.Context(), targetNode, in.Transport, in.PreferredPort)
	if err != nil {
		writePoolErr(w, err)
		return
	}
	tv4, tv6, err := s.al.TunnelIPsWith(r.Context(), targetNode, in.Transport, in.PreferredIPv4, in.PreferredIPv6)
	if err != nil {
		writePoolErr(w, err)
		return
	}
	h := &store.Host{
		Name: in.Name, Node: targetNode, OwnerID: id.User.ID, ConsumerID: consumer,
		WGPublicKey: in.PublicKey,
		TunnelIPv4:  tv4, TunnelIPv6: tv6,
		Transport: in.Transport, ListenPort: port,
		Keepalive: orDefault(in.Keepalive, 25),
		Params:    params,
	}
	if err := s.rc.PrepareHost(r.Context(), h); err != nil { // PSK + gw keypair + persist
		if errors.Is(err, store.ErrConflict) {
			http.Error(w, "a host with this name already exists", http.StatusConflict)
			return
		}
		http.Error(w, err.Error(), 500)
		return
	}
	_ = s.st.Event(r.Context(), id.User.ID, id.AuthMethod, "host.create", "host", h.ID.String(), []byte(`{}`))
	h.GWPrivateKey = ""
	h.WGPreSharedKey = ""
	writeJSON(w, h)
}

// patchHost is the post-creation edit surface: endpoint, keepalive and the
// invited consumer. BYOK keys are deliberately immutable — rotating a key
// is delete-and-create, because a half-rotated pair has no valid state.
func (s *Server) patchHost(w http.ResponseWriter, r *http.Request) {
	id := auth.From(r.Context())
	h, ok := s.hostFromURL(w, r)
	if !ok {
		return
	}
	if id.RoleOn(*h) != "owner" && !id.IsAdmin {
		http.Error(w, "403", http.StatusForbidden)
		return
	}
	var in struct {
		Endpoint   *string `json:"endpoint"`
		Keepalive  *int    `json:"keepalive"`
		ConsumerID *string `json:"consumer_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "bad json", 400)
		return
	}
	if in.Keepalive != nil && (*in.Keepalive < 0 || *in.Keepalive > 65535) {
		http.Error(w, "bad keepalive", 400)
		return
	}
	var consumer *uuid.UUID
	if in.ConsumerID != nil {
		// An empty string is the explicit "drop the invitation" form: it
		// restores the self-consumed state rather than being rejected, which
		// keeps PATCH symmetric with the create path.
		c := h.OwnerID
		if *in.ConsumerID != "" {
			parsed, err := uuid.Parse(*in.ConsumerID)
			if err != nil {
				http.Error(w, "bad consumer_id", 400)
				return
			}
			if _, err := s.st.UserByID(r.Context(), parsed); err != nil {
				http.Error(w, "unknown consumer", 404)
				return
			}
			c = parsed
		}
		consumer = &c
	}
	if err := s.st.UpdateHostFields(r.Context(), h.ID, in.Endpoint, in.Keepalive, consumer); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	s.rc.Trigger()
	_ = s.st.Event(r.Context(), id.User.ID, id.AuthMethod, "host.patch", "host", h.ID.String(), []byte(`{}`))
	nh, err := s.st.Host(r.Context(), h.ID)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	nh.GWPrivateKey, nh.WGPreSharedKey = "", ""
	writeJSON(w, nh)
}

func (s *Server) deleteHost(w http.ResponseWriter, r *http.Request) {
	id := auth.From(r.Context())
	h, ok := s.hostFromURL(w, r)
	if !ok {
		return
	}
	if id.RoleOn(*h) != "owner" && !id.IsAdmin {
		http.Error(w, "403", http.StatusForbidden)
		return
	}
	if err := s.st.DeleteHost(r.Context(), h.ID); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	s.rc.Trigger()
	_ = s.st.Event(r.Context(), id.User.ID, id.AuthMethod, "host.delete", "host", h.ID.String(), []byte(`{}`))
	w.WriteHeader(204)
}

// writePoolErr turns an allocator rejection into the status the client can act
// on: 409 when the pinned value is valid but occupied, 400 when it can never be
// allocated, 500 only for a real internal failure. A duplicate `--preferred-port`
// used to surface as 500, which reads like a broken daemon.
func writePoolErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, pool.ErrTaken):
		http.Error(w, err.Error(), http.StatusConflict)
	case errors.Is(err, pool.ErrInvalid):
		http.Error(w, err.Error(), http.StatusBadRequest)
	default:
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (s *Server) registerConsumerKey(w http.ResponseWriter, r *http.Request) {
	id := auth.From(r.Context())
	h, ok := s.hostFromURL(w, r)
	if !ok {
		return
	}
	if h.ConsumerID != id.User.ID && !id.IsAdmin {
		http.Error(w, "403", http.StatusForbidden)
		return
	}
	var in struct {
		PublicKey string `json:"wg_public_key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || len(in.PublicKey) != 44 {
		http.Error(w, "bad key (want 44-char wg public key)", 400)
		return
	}
	// A host is reachable through exactly one peer per key. Registering the
	// client's own key as the consumer's produced two [Peer] blocks sharing a
	// PublicKey but carrying different AllowedIPs; WireGuard keeps one and the
	// tunnel handshakes while silently dropping every packet. A second device
	// of the same person is legitimate — the same key is not.
	if h.WGPublicKey != "" && in.PublicKey == h.WGPublicKey {
		http.Error(w,
			"consumer key must differ from the host's client key: one key cannot be two peers",
			http.StatusConflict)
		return
	}
	// Re-registering the same key is a no-op: rotating the allocation on an
	// identical request would move the peer's address for no reason.
	if h.ConsumerWGPublicKey != nil && *h.ConsumerWGPublicKey == in.PublicKey {
		w.WriteHeader(204)
		return
	}
	tv4, tv6, err := s.al.TunnelIPs(r.Context(), h.Node, h.Transport)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if err := s.rc.PrepareConsumer(r.Context(), h, in.PublicKey, tv4, tv6); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	s.rc.Trigger()
	_ = s.st.Event(r.Context(), id.User.ID, id.AuthMethod, "host.consumer_key", "host", h.ID.String(), []byte(`{}`))
	w.WriteHeader(204)
}

func (s *Server) setState(w http.ResponseWriter, r *http.Request) {
	id := auth.From(r.Context())
	h, ok := s.hostFromURL(w, r)
	if !ok {
		return
	}
	if id.RoleOn(*h) != "owner" && !id.IsAdmin {
		http.Error(w, "403", http.StatusForbidden)
		return
	}
	var in struct {
		State string `json:"state"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil ||
		(in.State != "active" && in.State != "suspended") {
		http.Error(w, "bad state", 400)
		return
	}
	if err := s.st.UpdateHostState(r.Context(), h.ID, in.State); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	s.rc.Trigger()
	_ = s.st.Event(r.Context(), id.User.ID, id.AuthMethod, "host.state", "host", h.ID.String(),
		[]byte(`{"state":"`+in.State+`"}`))
	w.WriteHeader(204)
}

func (s *Server) clientConfig(w http.ResponseWriter, r *http.Request) {
	id := auth.From(r.Context())
	h, ok := s.hostFromURL(w, r)
	if !ok {
		return
	}
	if h.OwnerID != id.User.ID && !id.IsAdmin {
		http.Error(w, "403", http.StatusForbidden)
		return
	}
	// xray-vless ships an operator note on this side (the proxer dials the
	// client directly), not a tunnel client config
	if h.Transport == "xray-vless" {
		cfg, err := s.xr.RenderClientConfig(*h)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write(cfg)
		return
	}
	cfg, err := s.wg.RenderClientConfig(*h)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	_, _ = w.Write(cfg)
}

func (s *Server) consumerConfig(w http.ResponseWriter, r *http.Request) {
	id := auth.From(r.Context())
	h, ok := s.hostFromURL(w, r)
	if !ok {
		return
	}
	if h.ConsumerID != id.User.ID && !id.IsAdmin {
		http.Error(w, "403", http.StatusForbidden)
		return
	}
	// xray-vless consumer config needs the forwards: one dokodemo-door
	// inbound per forward, so we cannot reuse the wg renderer
	if h.Transport == "xray-vless" {
		fs, err := s.st.ForwardsByHost(r.Context(), h.ID)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		cfg, err := s.xr.RenderConsumerConfig(*h, fs)
		if err != nil {
			http.Error(w, "412: "+err.Error(), http.StatusPreconditionFailed)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write(cfg)
		return
	}
	cfg, err := s.wg.RenderConsumerConfig(*h)
	if err != nil {
		http.Error(w, "412: "+err.Error(), http.StatusPreconditionFailed)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	_, _ = w.Write(cfg)
}

func (s *Server) listForwards(w http.ResponseWriter, r *http.Request) {
	id := auth.From(r.Context())
	h, ok := s.hostFromURL(w, r)
	if !ok {
		return
	}
	if !id.CanSeeHost(*h) {
		http.Error(w, "403", http.StatusForbidden)
		return
	}
	// Non-nil for [] instead of null on empty results (see listHosts);
	// pgx scans zero rows into a nil slice, so restore the empty default.
	fs := []store.Forward{}
	f, err := s.st.ForwardsByHost(r.Context(), h.ID)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if f == nil {
		f = []store.Forward{}
	}
	fs = f
	writeJSON(w, fs)
}

func (s *Server) createForward(w http.ResponseWriter, r *http.Request) {
	id := auth.From(r.Context())
	h, ok := s.hostFromURL(w, r)
	if !ok {
		return
	}
	if id.RoleOn(*h) != "owner" && !id.IsAdmin {
		http.Error(w, "403", http.StatusForbidden)
		return
	}
	var in struct {
		PublicPort int    `json:"public_port"`
		TargetPort int    `json:"target_port"`
		Proto      string `json:"proto"`
		Label      string `json:"label"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil ||
		(in.Proto != "tcp" && in.Proto != "udp") ||
		in.PublicPort < 1 || in.PublicPort > 65535 ||
		in.TargetPort < 1 || in.TargetPort > 65535 {
		http.Error(w, "bad forward", 400)
		return
	}
	f := &store.Forward{HostID: h.ID, PublicPort: in.PublicPort,
		TargetPort: in.TargetPort, Proto: in.Proto, Label: in.Label}
	if err := s.st.CreateForward(r.Context(), f); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	s.rc.Trigger()
	_ = s.st.Event(r.Context(), id.User.ID, id.AuthMethod, "forward.create", "forward", f.ID.String(), []byte(`{}`))
	writeJSON(w, f)
}

func (s *Server) deleteForward(w http.ResponseWriter, r *http.Request) {
	id := auth.From(r.Context())
	h, ok := s.hostFromURL(w, r)
	if !ok {
		return
	}
	if id.RoleOn(*h) != "owner" && !id.IsAdmin {
		http.Error(w, "403", http.StatusForbidden)
		return
	}
	fid, err := uuid.Parse(chi.URLParam(r, "fid"))
	if err != nil {
		http.Error(w, "bad fid", 400)
		return
	}
	fs, err := s.st.ForwardsByHost(r.Context(), h.ID)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	found := false
	for _, f := range fs {
		if f.ID == fid {
			found = true
			break
		}
	}
	if !found {
		http.Error(w, "404", 404)
		return
	}
	if err := s.st.DeleteForward(r.Context(), fid); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	s.rc.Trigger()
	_ = s.st.Event(r.Context(), id.User.ID, id.AuthMethod, "forward.delete", "forward", fid.String(), []byte(`{}`))
	w.WriteHeader(204)
}

func (s *Server) listHostDNS(w http.ResponseWriter, r *http.Request) {
	h, ok := s.hostFromURL(w, r)
	if !ok {
		return
	}
	recs, err := s.st.DNSRecordsByHost(r.Context(), h.ID)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	writeJSON(w, recs)
}

// upsertHostDNS binds a name to the host itself: the name resolves to the
// proxer and the port picks the service, so one record serves every forward.
func (s *Server) upsertHostDNS(w http.ResponseWriter, r *http.Request) {
	id := auth.From(r.Context())
	h, ok := s.hostFromURL(w, r)
	if !ok {
		return
	}
	if id.RoleOn(*h) != "owner" && !id.IsAdmin {
		http.Error(w, "403", http.StatusForbidden)
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "bad json", 400)
		return
	}
	fqdn, err := normalizeDNSName(in.Name, s.cfg.DNSZone)
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	rec, err := s.st.UpsertHostDNSRecord(r.Context(), h.ID, fqdn)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			http.Error(w, "dns name already bound to another host or forward", http.StatusConflict)
			return
		}
		http.Error(w, err.Error(), 400)
		return
	}
	s.rc.Trigger()
	_ = s.st.Event(r.Context(), id.User.ID, id.AuthMethod, "dns.upsert", "host", h.ID.String(),
		mustMarshal(map[string]string{"name": rec.Name}))
	writeJSON(w, rec)
}

func (s *Server) deleteHostDNS(w http.ResponseWriter, r *http.Request) {
	id := auth.From(r.Context())
	h, ok := s.hostFromURL(w, r)
	if !ok {
		return
	}
	if id.RoleOn(*h) != "owner" && !id.IsAdmin {
		http.Error(w, "403", http.StatusForbidden)
		return
	}
	if err := s.st.DeleteHostDNSRecord(r.Context(), h.ID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			http.Error(w, "404", http.StatusNotFound)
			return
		}
		http.Error(w, err.Error(), 500)
		return
	}
	s.rc.Trigger()
	_ = s.st.Event(r.Context(), id.User.ID, id.AuthMethod, "dns.delete", "host", h.ID.String(), []byte(`{}`))
	w.WriteHeader(204)
}

func (s *Server) upsertForwardDNS(w http.ResponseWriter, r *http.Request) {
	id := auth.From(r.Context())
	f, h, ok := s.forwardFromURL(w, r)
	if !ok {
		return
	}
	if id.RoleOn(*h) != "owner" && !id.IsAdmin {
		http.Error(w, "403", http.StatusForbidden)
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "bad json", 400)
		return
	}
	fqdn, err := normalizeDNSName(in.Name, s.cfg.DNSZone)
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	rec, err := s.st.UpsertDNSRecord(r.Context(), f.ID, fqdn)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			http.Error(w, "dns name already bound to another forward", http.StatusConflict)
			return
		}
		http.Error(w, err.Error(), 400)
		return
	}
	s.rc.Trigger()
	_ = s.st.Event(r.Context(), id.User.ID, id.AuthMethod, "dns.upsert", "forward", f.ID.String(),
		mustMarshal(map[string]string{"name": rec.Name}))
	writeJSON(w, rec)
}

func (s *Server) deleteForwardDNS(w http.ResponseWriter, r *http.Request) {
	id := auth.From(r.Context())
	f, h, ok := s.forwardFromURL(w, r)
	if !ok {
		return
	}
	if id.RoleOn(*h) != "owner" && !id.IsAdmin {
		http.Error(w, "403", http.StatusForbidden)
		return
	}
	if err := s.st.DeleteDNSRecordByForward(r.Context(), f.ID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			http.Error(w, "404", 404)
			return
		}
		http.Error(w, err.Error(), 500)
		return
	}
	s.rc.Trigger()
	_ = s.st.Event(r.Context(), id.User.ID, id.AuthMethod, "dns.delete", "forward", f.ID.String(), []byte(`{}`))
	w.WriteHeader(204)
}

func (s *Server) forwardFromURL(w http.ResponseWriter, r *http.Request) (*store.Forward, *store.Host, bool) {
	id := auth.From(r.Context())
	fid, err := uuid.Parse(chi.URLParam(r, "fid"))
	if err != nil {
		http.Error(w, "bad fid", 400)
		return nil, nil, false
	}
	f, err := s.st.ForwardByID(r.Context(), fid)
	if errors.Is(err, store.ErrNotFound) {
		http.Error(w, "404", 404)
		return nil, nil, false
	}
	if err != nil {
		http.Error(w, err.Error(), 500)
		return nil, nil, false
	}
	h, err := s.st.Host(r.Context(), f.HostID)
	if errors.Is(err, store.ErrNotFound) {
		http.Error(w, "404", 404)
		return nil, nil, false
	}
	if err != nil {
		http.Error(w, err.Error(), 500)
		return nil, nil, false
	}
	if !id.CanSeeHost(*h) {
		http.Error(w, "403", http.StatusForbidden)
		return nil, nil, false
	}
	return f, h, true
}

func normalizeDNSName(raw, zone string) (string, error) {
	name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	z := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(zone)), ".")
	if z == "" {
		return "", errors.New("dns zone not configured")
	}
	if name == "" {
		return "", errors.New("bad dns name")
	}
	if strings.HasSuffix(name, "."+z) {
		name = strings.TrimSuffix(name, "."+z)
	}
	if name == "" || name == z {
		return "", errors.New("bad dns name: subdomain label required")
	}
	for _, lbl := range strings.Split(name, ".") {
		if len(lbl) == 0 || len(lbl) > 63 || lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return "", errors.New("bad dns label (a-z0-9-)")
		}
		for _, c := range lbl {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", errors.New("bad dns label (a-z0-9-)")
			}
		}
	}
	return name + "." + z, nil
}

// helpers

// hostFromURL loads the host and writes the error response itself.
func (s *Server) hostFromURL(w http.ResponseWriter, r *http.Request) (*store.Host, bool) {
	id := auth.From(r.Context())
	hid, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		http.Error(w, "bad id", 400)
		return nil, false
	}
	h, err := s.st.Host(r.Context(), hid)
	if errors.Is(err, store.ErrNotFound) {
		http.Error(w, "404", 404)
		return nil, false
	}
	if err != nil {
		http.Error(w, err.Error(), 500)
		return nil, false
	}
	if !id.CanSeeHost(*h) {
		http.Error(w, "403", http.StatusForbidden)
		return nil, false
	}
	return h, true
}

// interfaceClash reports a human-readable reason when a new host would share
// its interface name with one that already exists on the same node. It returns
// an empty string when the name is free.
func interfaceClash(existing []store.Host, name, transport string) string {
	want := wireguard.InterfaceNameFor(name, transport)
	max := wireguard.MaxNameFor(prefixFor(transport))
	for _, h := range existing {
		if wireguard.InterfaceName(h) != want || h.Transport != transport {
			continue
		}
		return fmt.Sprintf("name %q collides with host %q: both map to interface %q. "+
			"Names longer than %d characters are cut for the interface, so shorten this one",
			name, h.Name, want, max)
	}
	return ""
}

func prefixFor(transport string) string {
	if transport == "amneziawg" {
		return "awd-"
	}
	return "wgd-"
}

func validName(s string) bool {
	if len(s) == 0 || len(s) > 32 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

func orDefault(v, def int) int {
	if v == 0 {
		return def
	}
	return v
}

// mustMarshal builds an audit detail blob without hand-rolled JSON, so a
// label containing quotes or newlines cannot corrupt the event row.
func mustMarshal(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte(`{}`)
	}
	return b
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	_ = enc.Encode(v)
}
