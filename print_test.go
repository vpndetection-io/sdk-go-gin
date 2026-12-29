package vpndetectiongin_test

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	vpndetectiongin "github.com/vpndetection-io/sdk-go-gin/v3"
	"github.com/vpndetection-io/sdk-go/v6/middleware"
)

// Options are what an app logs at startup: they hold the key, and the adapter's
// own handlers beside the embedded options.
func TestPrintedOptionsShowEveryFieldAndNoKey(t *testing.T) {
	options := vpndetectiongin.Options{
		Options: middleware.Options[*gin.Context]{
			APIKey:  "s3cretkey",
			BaseURL: "https://alice:s3cretpw@api.example.test/v",
		},
		OnBlocked: func(*gin.Context, *middleware.Lookup) {},
		OnError:   func(*gin.Context, error) {},
	}
	type holding struct{ Middleware vpndetectiongin.Options }
	for _, value := range []any{options, &options, holding{options}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			if said := fmt.Sprintf(verb, value); strings.Contains(said, "s3cret") {
				t.Errorf("%s printed %s", verb, said)
			}
		}
	}

	printed := fmt.Sprintf("%+v", options)
	fields := reflect.TypeOf(options)
	for n := range fields.NumField() {
		if name := fields.Field(n).Name; !strings.Contains(printed, name+":") {
			t.Errorf("printed %s, which leaves %s out", printed, name)
		}
	}
	for _, want := range []string{"APIKey:[redacted]", "BaseURL:https://api.example.test/v", "OnBlocked:0x",
		"OnError:0x"} {
		if !strings.Contains(printed, want) {
			t.Errorf("printed %s, want it to say %s", printed, want)
		}
	}
}
