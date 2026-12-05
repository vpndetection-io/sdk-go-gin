// The middleware half of the shared conformance corpus, asserted END TO END
// through the adapter rather than against the core.
//
// The core's own assertions live in sdk-go's middleware package, once for the
// language. What this adds is that the adapter actually carries the condition
// through, refuses with the status it claims, and reports a plan gap where an
// app can see it - none of which a core-level test can reach.

package vpndetectiongin_test

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	vpndetectiongin "github.com/vpndetection-io/sdk-go-gin/v3"
	"github.com/vpndetection-io/sdk-go/v6/middleware"
)

// A slog handler that keeps the messages, which is how a warning gets asserted
// on: the middleware's only warning channel is a *slog.Logger.
type recorder struct {
	mu       sync.Mutex
	messages []string
	levels   []slog.Level
}

func (r *recorder) Enabled(context.Context, slog.Level) bool { return true }

func (r *recorder) Handle(_ context.Context, record slog.Record) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.messages = append(r.messages, record.Message)
	r.levels = append(r.levels, record.Level)
	return nil
}

// The messages logged at level or above.
func (r *recorder) seenAt(level slog.Level) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for i, message := range r.messages {
		if r.levels[i] >= level {
			out = append(out, message)
		}
	}
	return out
}

func (r *recorder) WithAttrs([]slog.Attr) slog.Handler { return r }

func (r *recorder) WithGroup(string) slog.Handler { return r }

func (r *recorder) seen() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.messages)
}

// A failed lookup the middleware logs as quota_exceeded: the capped answer, and
// the spent quota's 429 that replaced it (Status and Headers are the latter's).
type quotaCase struct {
	Why       string            `json:"why"`
	Status    int               `json:"status"`
	Headers   map[string]string `json:"headers"`
	Body      json.RawMessage   `json:"body"`
	Condition json.RawMessage   `json:"condition"`
	Expect    struct {
		FailOpen struct {
			Passes   bool `json:"passes"`
			Attached bool `json:"attached"`
		} `json:"failOpen"`
		FailClosed struct {
			Passes bool `json:"passes"`
		} `json:"failClosed"`
		Log struct {
			Level            string `json:"level"`
			Names            string `json:"names"`
			AtMostPerSeconds int    `json:"atMostPerSeconds"`
		} `json:"log"`
	} `json:"expect"`
}

type corpusData struct {
	Middleware struct {
		Capped     quotaCase `json:"capped"`
		QuotaSpent quotaCase `json:"quotaSpent"`
		Conditions []struct {
			Name      string          `json:"name"`
			Why       string          `json:"why"`
			Bogon     string          `json:"bogon"`
			Body      json.RawMessage `json:"body"`
			Condition json.RawMessage `json:"condition"`
			Expect    struct {
				Blocked bool     `json:"blocked"`
				Missing []string `json:"missing"`
			} `json:"expect"`
		} `json:"conditions"`
		InvalidConditions []struct {
			Name      string          `json:"name"`
			Why       string          `json:"why"`
			Condition json.RawMessage `json:"condition"`
		} `json:"invalidConditions"`
	} `json:"middleware"`
}

func TestCorpusConditions(t *testing.T) {
	for _, c := range corpus(t).Middleware.Conditions {
		t.Run(c.Name, func(t *testing.T) {
			ip := c.Bogon
			body := ""
			if ip == "" {
				var served map[string]json.RawMessage
				if err := json.Unmarshal(c.Body, &served); err != nil {
					t.Fatalf("parsing the fixture body: %v", err)
				}
				if err := json.Unmarshal(served["ip"], &ip); err != nil {
					t.Fatalf("parsing the fixture address: %v", err)
				}
				delete(served, "ip")
				rest, err := json.Marshal(served)
				if err != nil {
					t.Fatalf("re-marshalling the fixture body: %v", err)
				}
				// fakeAPI writes `{"ip":<ip>,<body>}`, so the body it takes is
				// the object's members without the braces.
				body = strings.TrimSuffix(strings.TrimPrefix(string(rest), "{"), "}")
			}

			api := newAPI(t, body)
			warnings := &recorder{}
			call := serve(t, vpndetectiongin.Options{
				Options: middleware.Options[*gin.Context]{
					Client:         api.client(t),
					IPSelector:     func(*gin.Context) string { return ip },
					BlockCondition: toConditions(t, c.Condition),
					Logger:         slog.New(warnings),
				},
			})

			status, out := call(nil)
			want := http.StatusOK
			if c.Expect.Blocked {
				want = http.StatusForbidden
			}
			if status != want {
				t.Errorf("status = %d, want %d (%s)", status, want, c.Why)
			}
			// A request that reaches the handler carries the peer's answer: a
			// middleware replaced by a no-op passes every case that blocks
			// nothing and reports nothing, unless this is asserted.
			if !c.Expect.Blocked && (!out.Attached || out.IP != ip) {
				t.Errorf("the handler saw an answer attached = %v for %q, want one attached for %q (%s)",
					out.Attached, out.IP, ip, c.Why)
			}

			var reported []string
			for _, w := range warnings.seen() {
				if strings.Contains(w, "does not include") {
					reported = append(reported, w)
				}
			}
			if len(reported) != min(len(c.Expect.Missing), 1) {
				t.Fatalf("reported %d plan gaps, want %d (%s)",
					len(reported), min(len(c.Expect.Missing), 1), c.Why)
			}
			for _, member := range c.Expect.Missing {
				if !strings.Contains(reported[0], member) {
					t.Errorf("the warning does not name %q: %s (%s)", member, reported[0], c.Why)
				}
			}
		})
	}
}

// A capped lookup is a failed one: the visitor passes with nothing attached but
// the reason, unless FailClosed refuses it, no condition is evaluated, and the
// middleware logs it at error level, naming quota_exceeded, once however many
// requests are capped.
func TestCorpusACappedLookupIsAFailedLookup(t *testing.T) {
	c := corpus(t).Middleware.Capped
	if c.Expect.Log.Level != "error" || c.Expect.Log.Names != "quota_exceeded" {
		t.Fatalf("the corpus expects a %q log naming %q", c.Expect.Log.Level, c.Expect.Log.Names)
	}
	ip, body := splitBody(t, c.Body)
	for _, failClosed := range []bool{false, true} {
		t.Run(fmt.Sprintf("failClosed %v", failClosed), func(t *testing.T) {
			logs := &recorder{}
			call := serve(t, vpndetectiongin.Options{
				Options: middleware.Options[*gin.Context]{
					Client:         newAPI(t, body).client(t),
					IPSelector:     func(*gin.Context) string { return ip },
					BlockCondition: toConditions(t, c.Condition),
					FailClosed:     failClosed,
					OnMissingField: middleware.MissingFieldError,
					Logger:         slog.New(logs),
				},
			})
			for range 3 {
				status, out := call(nil)
				want := http.StatusOK
				if failClosed {
					want = http.StatusForbidden
				}
				if status != want {
					t.Fatalf("status = %d, want %d: a capped lookup is a failed one (%s)", status, want, c.Why)
				}
				if failClosed {
					continue
				}
				if out.Answered != c.Expect.FailOpen.Attached || !strings.Contains(out.Err, "quota_exceeded") {
					t.Errorf("the handler saw an answer = %v and the error %q, want none and quota_exceeded",
						out.Answered, out.Err)
				}
			}
			logged := logs.seenAt(slog.LevelError)
			if len(logged) != 1 || !strings.Contains(logged[0], c.Expect.Log.Names) {
				t.Errorf("logged %q at error level for 3 capped requests, want one naming %s", logged, c.Expect.Log.Names)
			}
			if got := logs.seen(); len(got) != 1 {
				t.Errorf("logged %q, want only the error: no condition was evaluated", got)
			}
		})
	}
}

// A spent quota is the capped lookup with no answer to carry: a 429
// quota_exceeded with no Retry-After. It is the same failed lookup, so the
// visitor passes with nothing attached but the reason, unless FailClosed refuses
// it, and it is logged the same: at error level, naming quota_exceeded, once
// however many requests the spent quota refuses.
func TestCorpusASpentQuotaIsAFailedLookupLoggedOnce(t *testing.T) {
	c := corpus(t).Middleware.QuotaSpent
	if c.Status != http.StatusTooManyRequests || len(c.Headers) != 0 || c.Expect.Log.Level != "error" ||
		c.Expect.Log.Names != "quota_exceeded" || c.Expect.Log.AtMostPerSeconds != 60 {
		t.Fatalf("the corpus carries %+v, want a bare 429 logged as an error naming quota_exceeded once a minute", c)
	}
	for _, failClosed := range []bool{false, true} {
		t.Run(fmt.Sprintf("failClosed %v", failClosed), func(t *testing.T) {
			logs := &recorder{}
			api := newAPI(t, "")
			api.status, api.errorBody = c.Status, string(c.Body)
			call := serve(t, vpndetectiongin.Options{
				Options: middleware.Options[*gin.Context]{
					Client:         api.client(t),
					IPSelector:     fixedIP,
					BlockCondition: toConditions(t, c.Condition),
					FailClosed:     failClosed,
					OnMissingField: middleware.MissingFieldError,
					Logger:         slog.New(logs),
				},
			})
			for range 3 {
				status, out := call(nil)
				want := http.StatusOK
				if failClosed {
					want = http.StatusForbidden
				}
				if status != want {
					t.Fatalf("status = %d, want %d: a spent quota is a failed lookup (%s)", status, want, c.Why)
				}
				if failClosed {
					continue
				}
				if out.Answered != c.Expect.FailOpen.Attached || !strings.Contains(out.Err, "quota_exceeded") {
					t.Errorf("the handler saw an answer = %v and the error %q, want none and quota_exceeded",
						out.Answered, out.Err)
				}
			}
			if got := len(api.addresses()); got != 3 {
				t.Errorf("the API was asked %d times, want 3: a refusal is not cached", got)
			}
			logged := logs.seenAt(slog.LevelError)
			if len(logged) != 1 || !strings.Contains(logged[0], c.Expect.Log.Names) {
				t.Errorf("logged %q at error level for 3 refused requests, want one naming %s", logged, c.Expect.Log.Names)
			}
			if got := logs.seen(); len(got) != 1 {
				t.Errorf("logged %q, want only the error: no condition was evaluated", got)
			}
		})
	}
}

// Only a quota_exceeded writes that line: a server error, a refused key and a
// rate limit that asks for a wait fail open the same way and say nothing.
func TestAFailedLookupThatIsNotAQuotaLogsNoError(t *testing.T) {
	for name, fail := range map[string]func(api *fakeAPI){
		"a server error": func(api *fakeAPI) { api.status = http.StatusInternalServerError },
		"a refused key":  func(api *fakeAPI) { api.status = http.StatusUnauthorized },
		"a rate limit": func(api *fakeAPI) {
			api.status, api.retryAfter = http.StatusTooManyRequests, "30"
		},
	} {
		t.Run(name, func(t *testing.T) {
			logs := &recorder{}
			api := newAPI(t, "")
			fail(api)
			call := serve(t, vpndetectiongin.Options{Options: middleware.Options[*gin.Context]{
				Client:         api.client(t),
				IPSelector:     fixedIP,
				BlockCondition: middleware.Conditions{{"is_vpn": true}},
				Logger:         slog.New(logs),
			}})
			for range 3 {
				status, out := call(nil)
				if status != http.StatusOK || out.Answered || out.Err == "" {
					t.Fatalf("status = %d, answered = %v, err = %q, want a failed lookup that passes", status, out.Answered, out.Err)
				}
			}
			if got := logs.seenAt(slog.LevelError); len(got) != 0 {
				t.Errorf("logged %q at error level, want nothing: it is not a quota_exceeded", got)
			}
		})
	}
}

// An answer that is not capped logs nothing at error level.
func TestAnUncappedLookupLogsNoError(t *testing.T) {
	logs := &recorder{}
	call := serve(t, vpndetectiongin.Options{Options: middleware.Options[*gin.Context]{
		Client:         newAPI(t, `"is_vpn":true,"cap_reached":false`).client(t),
		IPSelector:     fixedIP,
		BlockCondition: middleware.Conditions{{"is_vpn": true}},
		Logger:         slog.New(logs),
	}})
	if status, _ := call(nil); status != http.StatusForbidden {
		t.Errorf("status = %d, want 403: the answer is decided on", status)
	}
	if got := logs.seenAt(slog.LevelError); len(got) != 0 {
		t.Errorf("logged %q at error level, want nothing", got)
	}
}

// fakeAPI writes the address itself, so a fixture body is its other members.
func splitBody(t *testing.T, raw json.RawMessage) (string, string) {
	t.Helper()
	var served map[string]json.RawMessage
	if err := json.Unmarshal(raw, &served); err != nil {
		t.Fatalf("parsing the fixture body: %v", err)
	}
	var ip string
	if err := json.Unmarshal(served["ip"], &ip); err != nil {
		t.Fatalf("parsing the fixture address: %v", err)
	}
	delete(served, "ip")
	rest, err := json.Marshal(served)
	if err != nil {
		t.Fatalf("re-marshalling the fixture body: %v", err)
	}
	return ip, strings.TrimSuffix(strings.TrimPrefix(string(rest), "{"), "}")
}

func TestCorpusRefusesAConditionThatConstrainsNothing(t *testing.T) {
	for _, c := range corpus(t).Middleware.InvalidConditions {
		t.Run(c.Name, func(t *testing.T) {
			_, err := vpndetectiongin.New(vpndetectiongin.Options{
				Options: middleware.Options[*gin.Context]{
					BlockCondition: toConditions(t, c.Condition),
				},
			})
			if err == nil {
				t.Errorf("New accepted a condition that constrains nothing (%s)", c.Why)
			}
		})
	}
}

// The corpus is language-neutral JSON, so a bound arrives as an object with
// gte/gt/lte/lt keys and an any-of as an array. Rebuilding them into the Go
// types here is what keeps the corpus readable by twelve languages instead of
// carrying one language's spelling.
func toConditions(t *testing.T, raw json.RawMessage) middleware.Conditions {
	t.Helper()
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatalf("parsing the condition: %v", err)
	}
	if list, ok := value.([]any); ok {
		out := make(middleware.Conditions, 0, len(list))
		for _, entry := range list {
			out = append(out, toCondition(t, entry))
		}
		return out
	}
	return middleware.Conditions{toCondition(t, value)}
}

func toCondition(t *testing.T, value any) middleware.BlockCondition {
	t.Helper()
	object, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("a condition must be an object, got %T", value)
	}
	out := middleware.BlockCondition{}
	for key, entry := range object {
		out[key] = toValue(t, entry)
	}
	return out
}

var boundKeys = []string{"gte", "gt", "lte", "lt"}

func toValue(t *testing.T, value any) any {
	t.Helper()
	switch v := value.(type) {
	case []any:
		return middleware.AnyOf(v...)
	case map[string]any:
		if isBound(v) {
			bound := middleware.Bound{}
			for key, n := range v {
				switch key {
				case "gte":
					bound = bound.Gte(n.(float64))
				case "gt":
					bound = bound.Gt(n.(float64))
				case "lte":
					bound = bound.Lte(n.(float64))
				case "lt":
					bound = bound.Lt(n.(float64))
				}
			}
			return bound
		}
		return toCondition(t, v)
	default:
		return value
	}
}

func isBound(object map[string]any) bool {
	if len(object) == 0 {
		return false
	}
	for key := range object {
		if !slices.Contains(boundKeys, key) {
			return false
		}
	}
	return true
}

func corpus(t *testing.T) corpusData {
	t.Helper()
	raw, err := os.ReadFile("testdata/testdata.json")
	if err != nil {
		t.Fatalf("reading the corpus: %v", err)
	}
	var data corpusData
	if err := json.Unmarshal(raw, &data); err != nil {
		t.Fatalf("parsing the corpus: %v", err)
	}
	if len(data.Middleware.Conditions) == 0 {
		t.Fatal("no middleware corpus in testdata/")
	}
	return data
}
