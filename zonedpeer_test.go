// gin's ClientIP reads no IPv6 zone and answers "" for a peer that has one, as
// one on a local link does.

package vpndetectiongin_test

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	vpndetectiongin "github.com/vpndetection-io/sdk-go-gin/v3"
	"github.com/vpndetection-io/sdk-go/v6/middleware"
)

// gin trusts every peer here, its default, and the request carries forged
// forwarding headers, so an address a visitor wrote would show.
func TestAPeerWithAZoneIsReadFromTheConnection(t *testing.T) {
	selectors := map[string]middleware.IPSelector[*gin.Context]{
		"by default":                nil,
		"DefaultIPSelector":         vpndetectiongin.DefaultIPSelector,
		"a header that is absent":   vpndetectiongin.HeaderIPSelector("CF-Connecting-IP"),
		"no X-Forwarded-For at all": vpndetectiongin.XFFIPSelector(1),
	}
	for name, selector := range selectors {
		t.Run(name, func(t *testing.T) {
			api := newAPI(t, "")
			// FailClosed, so an address left unresolved refuses the request.
			mw, err := vpndetectiongin.New(vpndetectiongin.Options{Options: middleware.Options[*gin.Context]{
				Client:     api.client(t),
				IPSelector: selector,
				FailClosed: true,
				Logger:     slog.New(&recorder{}),
			}})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			var lookup *middleware.Lookup
			engine := gin.New()
			engine.Use(mw)
			engine.GET("/", func(c *gin.Context) { lookup = vpndetectiongin.FromContext(c) })
			for _, peer := range []string{"fe80::1%eth0", "::1%lo"} {
				lookup = nil
				request := httptest.NewRequest(http.MethodGet, "/", nil)
				request.RemoteAddr = "[" + peer + "]:1234"
				request.Header.Set("X-Real-IP", publicIP)
				if name != "no X-Forwarded-For at all" {
					request.Header.Set("X-Forwarded-For", publicIP)
				}
				response := httptest.NewRecorder()
				engine.ServeHTTP(response, request)
				if response.Code != http.StatusOK || lookup == nil {
					t.Fatalf("%s: answered %d, want the request passed", peer, response.Code)
				}
				if lookup.IP != peer || lookup.Err != nil || lookup.Result == nil || !lookup.Result.IsBogon {
					t.Errorf("%s: attached %+v, want the peer answered as a bogon", peer, lookup)
				}
			}
			if asked := api.addresses(); len(asked) != 0 {
				t.Errorf("asked about %v; a bogon is answered locally", asked)
			}
		})
	}
}

// A RemoteAddr with no port, a unix socket's among them, names no peer: there is
// still no address, whatever the request's headers claim.
func TestAConnectionWithNoPeerAddressResolvesNone(t *testing.T) {
	for _, remoteAddr := range []string{"@", ""} {
		api := newAPI(t, "")
		mw, err := vpndetectiongin.New(vpndetectiongin.Options{Options: middleware.Options[*gin.Context]{
			Client:     api.client(t),
			FailClosed: true,
			Logger:     slog.New(&recorder{}),
		}})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		engine := gin.New()
		engine.Use(mw)
		engine.GET("/", func(c *gin.Context) { c.Status(http.StatusOK) })
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		request.RemoteAddr = remoteAddr
		request.Header.Set("X-Forwarded-For", publicIP)
		response := httptest.NewRecorder()
		engine.ServeHTTP(response, request)
		if response.Code != http.StatusForbidden || len(api.addresses()) != 0 {
			t.Errorf("%q: answered %d and asked about %v, want 403 and nothing", remoteAddr, response.Code,
				api.addresses())
		}
	}
}
