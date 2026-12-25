// Text a visitor wrote where an address belongs is looked up nowhere, through a
// real request cycle.

package vpndetectiongin_test

import (
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/vpndetection-io/sdk-go/v6/middleware"
)

// Through v3.0.7 "myip" asked about the server itself, and that answer was the
// visitor's.
func TestTextThatIsNoAddressIsNotLookedUp(t *testing.T) {
	for _, failClosed := range []bool{false, true} {
		api := newOrigin(t, http.StatusOK, nil, map[string]any{"ip": peer, "is_vpn": true})
		handler := mounted(t, middleware.Options[*gin.Context]{
			APIKey: "key", BaseURL: api.url, IPSelector: byHeader("X-Client-IP"),
			BlockCondition: middleware.Conditions{{"is_vpn": true}}, FailClosed: failClosed,
		})
		want := http.StatusOK
		if failClosed {
			want = http.StatusForbidden
		}
		for _, text := range []string{"myip", "batch", "example.com"} {
			if status := visit(handler, peer, map[string]string{"X-Client-IP": text}); status != want {
				t.Errorf("%q with FailClosed %v: status = %d, want %d", text, failClosed, status, want)
			}
		}
		if len(api.paths) != 0 {
			t.Errorf("asked the API %q, want nothing", api.paths)
		}
	}
}
