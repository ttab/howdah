package howdah

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// newDiscoveredProvider is a provider built the way an application builds
// one, from a discovery document, since that is the only place an
// end_session_endpoint can come from. An empty endSession leaves it out.
func newDiscoveredProvider(t *testing.T, endSession string) *oidc.Provider {
	t.Helper()

	mux := http.NewServeMux()
	server := httptest.NewServer(mux)

	t.Cleanup(server.Close)

	mux.HandleFunc("GET /.well-known/openid-configuration",
		func(w http.ResponseWriter, _ *http.Request) {
			doc := map[string]string{
				"issuer":                 server.URL,
				"authorization_endpoint": server.URL + "/auth",
				"token_endpoint":         server.URL + "/token",
				"jwks_uri":               server.URL + "/jwks",
			}

			if endSession != "" {
				doc["end_session_endpoint"] = endSession
			}

			w.Header().Set("Content-Type", "application/json")

			err := json.NewEncoder(w).Encode(doc)
			if err != nil {
				t.Errorf("write the discovery document: %v", err)
			}
		})

	provider, err := oidc.NewProvider(context.Background(), server.URL)
	if err != nil {
		t.Fatalf("discover the provider: %v", err)
	}

	return provider
}

const testEndSession = "https://idp.example.com/logout?ui_locales=sv"

func newProviderLogoutAuth(
	t *testing.T, store TokenStore, opts ...OIDCAuthOption,
) *OIDCAuth {
	t.Helper()

	provider := newDiscoveredProvider(t, testEndSession)

	auth, err := NewOIDCAuth(
		provider,
		provider.Verifier(&oidc.Config{ClientID: "test"}),
		oauth2.Config{
			ClientID:    "test",
			Endpoint:    provider.Endpoint(),
			RedirectURL: testRedirectURL,
		},
		newTestAuthKeyring(t),
		append([]OIDCAuthOption{
			WithTokenStore(store), WithProviderLogout(),
		}, opts...)...)
	if err != nil {
		t.Fatalf("create auth: %v", err)
	}

	return auth
}

func newLoggedInStore() *stableHandleStore {
	return &stableHandleStore{session: StoredToken{
		Handle:  "row-handle",
		Token:   &oauth2.Token{AccessToken: "access"},
		IDToken: "the-id-token",
	}}
}

// logout runs GET /auth/logout on host, with the session cookie when handle
// is set, and returns where the browser is sent.
func logout(t *testing.T, auth *OIDCAuth, host string, handle string) *url.URL {
	t.Helper()

	r := httptest.NewRequest("GET", "/auth/logout", nil)
	r.Host = host

	if handle != "" {
		r.AddCookie(&http.Cookie{Name: auth.cookieName, Value: handle})
	}

	w := httptest.NewRecorder()

	_, err := auth.authLogout(r.Context(), w, r)
	if !errors.Is(err, ErrSkipRender) {
		t.Fatalf("got error %v, want ErrSkipRender", err)
	}

	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse the logout redirect: %v", err)
	}

	return loc
}

func TestProviderLogout(t *testing.T) {
	store := newLoggedInStore()
	auth := newProviderLogoutAuth(t, store)

	loc := logout(t, auth, "primary.example.com", "row-handle")

	if got := loc.Scheme + "://" + loc.Host + loc.Path; got != "https://idp.example.com/logout" {
		t.Errorf("sent to %q, want the end_session_endpoint", got)
	}

	q := loc.Query()

	want := map[string]string{
		"client_id":                "test",
		"id_token_hint":            "the-id-token",
		"post_logout_redirect_uri": "https://primary.example.com/",
		// The endpoint's own query survives.
		"ui_locales": "sv",
	}

	for k, v := range want {
		if q.Get(k) != v {
			t.Errorf("%s: got %q, want %q", k, q.Get(k), v)
		}
	}

	// howdah's own session is gone as well, not left to the provider.
	if len(store.deleted) != 1 || store.deleted[0] != "row-handle" {
		t.Errorf("deleted %v, want the session", store.deleted)
	}
}

// A logout on one of the callback hosts comes back to that host, and one on
// any other host to RedirectURL's.
func TestProviderLogoutComesBackToTheHost(t *testing.T) {
	auth := newProviderLogoutAuth(t, newLoggedInStore(),
		WithCallbackHosts("secondary.example.com"))

	cases := map[string]string{
		"secondary.example.com": "https://secondary.example.com/",
		"evil.example.net":      "https://primary.example.com/",
	}

	for host, want := range cases {
		loc := logout(t, auth, host, "row-handle")

		got := loc.Query().Get("post_logout_redirect_uri")
		if got != want {
			t.Errorf("logout on %q: back to %q, want %q", host, got, want)
		}
	}
}

// Without a session there is no id_token to hint with, and the provider is
// still asked to end its own.
func TestProviderLogoutWithoutASession(t *testing.T) {
	auth := newProviderLogoutAuth(t, newLoggedInStore())

	loc := logout(t, auth, "primary.example.com", "")

	if loc.Host != "idp.example.com" {
		t.Errorf("sent to %q, want the provider", loc.String())
	}

	if loc.Query().Has("id_token_hint") {
		t.Error("an id_token_hint without a session")
	}
}

func TestLogoutStaysLocalByDefault(t *testing.T) {
	provider := newDiscoveredProvider(t, testEndSession)

	auth, err := NewOIDCAuth(
		provider,
		provider.Verifier(&oidc.Config{ClientID: "test"}),
		oauth2.Config{ClientID: "test", RedirectURL: testRedirectURL},
		newTestAuthKeyring(t),
		WithTokenStore(newLoggedInStore()))
	if err != nil {
		t.Fatalf("create auth: %v", err)
	}

	loc := logout(t, auth, "primary.example.com", "row-handle")
	if loc.String() != "/" {
		t.Errorf("sent to %q, want /", loc.String())
	}
}

func TestProviderLogoutNeedsAnEndpointAndAnAbsoluteRedirectURL(t *testing.T) {
	cases := []struct {
		name       string
		endSession string
		redirect   string
	}{
		{"no end_session_endpoint", "", testRedirectURL},
		{"relative RedirectURL", testEndSession, "/auth/callback"},
	}

	for _, c := range cases {
		provider := newDiscoveredProvider(t, c.endSession)

		_, err := NewOIDCAuth(
			provider,
			provider.Verifier(&oidc.Config{ClientID: "test"}),
			oauth2.Config{ClientID: "test", RedirectURL: c.redirect},
			newTestAuthKeyring(t),
			WithProviderLogout())
		if err == nil {
			t.Errorf("%s: expected an error", c.name)
		}
	}
}
