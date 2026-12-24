// Which address is looked up where a proxy writes X-Forwarded-For.

package vpndetectiongin_test

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	vpndetectiongin "github.com/vpndetection-io/sdk-go-gin/v3"
	"github.com/vpndetection-io/sdk-go/v6/middleware"
)

func proxied(t *testing.T, api *fakeAPI, logs *recorder, trusted []string) *gin.Engine {
	t.Helper()
	handler, err := vpndetectiongin.New(vpndetectiongin.Options{Options: middleware.Options[*gin.Context]{
		Client: api.client(t), Logger: slog.New(logs),
	}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	engine := gin.New()
	if err := engine.SetTrustedProxies(trusted); err != nil {
		t.Fatalf("SetTrustedProxies: %v", err)
	}
	engine.GET("/", handler, func(c *gin.Context) { c.Status(http.StatusOK) })
	return engine
}

// A proxy such as HAProxy adds its own X-Forwarded-For line under the
// visitor's, and Gin 1.11 read the first line alone, so a visitor behind it
// chose the address that was looked up.
func TestTheProxysForwardedLineWinsOverTheVisitors(t *testing.T) {
	api := newAPI(t, "")
	engine := proxied(t, api, &recorder{}, []string{"10.0.0.0/8"})
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "10.0.0.5:40000"
	request.Header.Add("X-Forwarded-For", "1.1.1.1")
	request.Header.Add("X-Forwarded-For", publicIP)
	engine.ServeHTTP(httptest.NewRecorder(), request)
	if got := api.addresses(); !slices.Equal(got, []string{publicIP}) {
		t.Errorf("asked %q, want the address the proxy wrote, %s", got, publicIP)
	}
}

// Gin 1.12 trusts a Unix socket's peer whatever SetTrustedProxies says, and
// answers "<nil>" where no header names an address.
func TestAUnixSocketRequestWithNoForwardedAddressResolvesNone(t *testing.T) {
	api := newAPI(t, "")
	logs := &recorder{}
	engine := proxied(t, api, logs, nil)
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "@"
	request = request.WithContext(context.WithValue(request.Context(), http.LocalAddrContextKey,
		&net.UnixAddr{Name: "/run/app.sock", Net: "unix"}))
	engine.ServeHTTP(httptest.NewRecorder(), request)
	got := logs.seen()
	if asked := api.addresses(); len(asked) != 0 || len(got) != 1 ||
		!strings.Contains(got[0], "could not resolve a client address") {
		t.Errorf("asked %q and logged %q, want no lookup and the unresolved warning", asked, got)
	}
	// The last entry is the one the proxy on the socket wrote.
	request.Header.Set("X-Forwarded-For", "1.1.1.1, "+publicIP)
	engine.ServeHTTP(httptest.NewRecorder(), request)
	if asked := api.addresses(); !slices.Equal(asked, []string{publicIP}) {
		t.Errorf("asked %q, want %s from the socket peer's header", asked, publicIP)
	}
}
