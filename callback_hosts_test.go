package howdah

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const testRedirectURL = "https://primary.example.com/auth/callback"

func newCallbackHostsAuth(
	t *testing.T, provider *oidc.Provider, opts ...OIDCAuthOption,
) *OIDCAuth {
	t.Helper()

	auth, err := NewOIDCAuth(
		provider,
		provider.Verifier(&oidc.Config{ClientID: "test"}),
		oauth2.Config{
			ClientID:    "test",
			Endpoint:    provider.Endpoint(),
			RedirectURL: testRedirectURL,
		},
		newTestAuthKeyring(t),
		opts...)
	if err != nil {
		t.Fatalf("create auth: %v", err)
	}

	return auth
}

// loginRedirectURI starts a login on host and returns the redirect_uri the
// authorization request sends the browser to the provider with.
func loginRedirectURI(t *testing.T, auth *OIDCAuth, host string) string {
	t.Helper()

	r := httptest.NewRequest("POST", "/auth/login", nil)
	r.Host = host

	w := httptest.NewRecorder()

	_, err := auth.authRedirect(context.Background(), w, r)
	if !errors.Is(err, ErrSkipRender) {
		t.Fatalf("got error %v, want ErrSkipRender", err)
	}

	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse the authorization redirect: %v", err)
	}

	return loc.Query().Get("redirect_uri")
}

func TestCallbackHostsAuthorizationRequest(t *testing.T) {
	provider := newTestProvider(t, http.NotFound)

	auth := newCallbackHostsAuth(t, provider,
		WithCallbackHosts("secondary.example.com", "Third.example.com:8443"))

	cases := []struct {
		host string
		want string
	}{
		{"primary.example.com", testRedirectURL},
		{"secondary.example.com", "https://secondary.example.com/auth/callback"},
		{"SECONDARY.example.com", "https://SECONDARY.example.com/auth/callback"},
		{"third.example.com:8443", "https://third.example.com:8443/auth/callback"},
		// The Host header is the client's to write: an unlisted one
		// must never reach the provider.
		{"evil.example.net", testRedirectURL},
		{"secondary.example.com:8443", testRedirectURL},
	}

	for _, c := range cases {
		got := loginRedirectURI(t, auth, c.host)
		if got != c.want {
			t.Errorf("login on %q: redirect_uri %q, want %q",
				c.host, got, c.want)
		}
	}
}

// Without callback hosts the authorization request is what it was before
// they existed.
func TestCallbackHostsUnsetKeepsRedirectURL(t *testing.T) {
	provider := newTestProvider(t, http.NotFound)

	auth := newCallbackHostsAuth(t, provider)

	got := loginRedirectURI(t, auth, "secondary.example.com")
	if got != testRedirectURL {
		t.Errorf("redirect_uri %q, want %q", got, testRedirectURL)
	}
}

// The code exchange has to repeat the redirect_uri of the authorization
// request, or the provider refuses it.
func TestCallbackHostsCodeExchange(t *testing.T) {
	quietLogs(t)

	sent := make(chan string, 1)

	provider := newTestProvider(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/token" {
			http.NotFound(w, r)

			return
		}

		err := r.ParseForm()
		if err != nil {
			t.Errorf("parse the token request: %v", err)
		}

		// oauth2 retries a refused exchange with the other client
		// authentication style, so this runs more than once.
		select {
		case sent <- r.PostForm.Get("redirect_uri"):
		default:
		}

		http.Error(w, "no", http.StatusBadRequest)
	})

	auth := newCallbackHostsAuth(t, provider,
		WithCallbackHosts("secondary.example.com"))

	r := httptest.NewRequest("GET",
		"/auth/callback?state=s&code=c", nil)
	r.Host = "secondary.example.com"
	r.AddCookie(&http.Cookie{Name: "state", Value: "s"})
	r.AddCookie(&http.Cookie{Name: "nonce", Value: "n"})

	_, _ = auth.authCallback(context.Background(), httptest.NewRecorder(), r)

	select {
	case got := <-sent:
		want := "https://secondary.example.com/auth/callback"
		if got != want {
			t.Errorf("exchange redirect_uri %q, want %q", got, want)
		}
	default:
		t.Fatal("the callback never reached the token endpoint")
	}
}

func TestCallbackHostsNeedAnAbsoluteRedirectURL(t *testing.T) {
	provider := newTestProvider(t, http.NotFound)

	for _, redirect := range []string{"", "/auth/callback"} {
		_, err := NewOIDCAuth(
			provider,
			provider.Verifier(&oidc.Config{ClientID: "test"}),
			oauth2.Config{ClientID: "test", RedirectURL: redirect},
			newTestAuthKeyring(t),
			WithCallbackHosts("secondary.example.com"))
		if err == nil {
			t.Errorf("RedirectURL %q: expected an error", redirect)
		}
	}
}
