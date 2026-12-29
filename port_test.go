package vpndetectiongin_test

import (
	"net/http"
	"slices"
	"testing"

	"github.com/gin-gonic/gin"
	vpndetectiongin "github.com/vpndetection-io/sdk-go-gin/v3"
	"github.com/vpndetection-io/sdk-go/v6/middleware"
)

// Some proxies write the visitor's address with its port. c.ClientIP can't read
// such a header, so a selector reads it here.
func TestAForwardedAddressWithItsPortIsRefused(t *testing.T) {
	api := newAPI(t, "")
	call := serve(t, vpndetectiongin.Options{Options: middleware.Options[*gin.Context]{
		Client:         api.client(t),
		IPSelector:     vpndetectiongin.XFFIPSelector(1),
		BlockCondition: middleware.Conditions{{"is_vpn": true}},
	}})
	status, _ := call(map[string]string{"X-Forwarded-For": publicIP + ":51234"})
	if status != http.StatusForbidden {
		t.Errorf("status = %d, want 403", status)
	}
	if asked := api.addresses(); !slices.Equal(asked, []string{publicIP}) {
		t.Errorf("asked about %q, want %s without its port", asked, publicIP)
	}
}
