// The shared cases for failed lookups, a missing key, a long User-Agent and a
// plan gap, each through a real request cycle from a PUBLIC peer, with the
// default address selector unless a case names a header.

package vpndetectiongin_test

import (
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	vpndetectiongin "github.com/vpndetection-io/sdk-go-gin/v3"
	"github.com/vpndetection-io/sdk-go/v6/middleware"
)

const peer = "146.70.116.130"

type sharedCases struct {
	Middleware struct {
		Conditions []struct {
			Name      string          `json:"name"`
			Why       string          `json:"why"`
			Bogon     string          `json:"bogon"`
			Body      map[string]any  `json:"body"`
			Condition json.RawMessage `json:"condition"`
			Expect    struct {
				Blocked bool     `json:"blocked"`
				Missing []string `json:"missing"`
			} `json:"expect"`
		} `json:"conditions"`
		BogonWarning struct {
			Zoned struct {
				IP    string `json:"ip"`
				Names string `json:"names"`
			} `json:"zoned"`
		} `json:"bogonWarning"`
		FailedLookups struct {
			Condition json.RawMessage `json:"condition"`
			Cases     []struct {
				Name    string            `json:"name"`
				Status  int               `json:"status"`
				Headers map[string]string `json:"headers"`
				Body    map[string]string `json:"body"`
				Log     *struct {
					Level string `json:"level"`
					Names string `json:"names"`
				} `json:"log"`
			} `json:"cases"`
		} `json:"failedLookups"`
		NoKey struct {
			Keys     []*string `json:"keys"`
			Warnings int       `json:"warnings"`
			Names    string    `json:"names"`
		} `json:"noKey"`
		LongAgent struct {
			IP        string          `json:"ip"`
			Condition json.RawMessage `json:"condition"`
			Agents    []struct {
				Prefix    string `json:"prefix"`
				Repeat    string `json:"repeat"`
				Times     int    `json:"times"`
				SentBytes int    `json:"sentBytes"`
			} `json:"agents"`
		} `json:"longAgent"`
	} `json:"middleware"`
}

func shared(t *testing.T) sharedCases {
	t.Helper()
	raw, err := os.ReadFile("testdata/testdata.json")
	if err != nil {
		t.Fatalf("reading the shared cases: %v", err)
	}
	var data sharedCases
	if err := json.Unmarshal(raw, &data); err != nil {
		t.Fatalf("parsing the shared cases: %v", err)
	}
	m := data.Middleware
	if len(m.Conditions) == 0 || len(m.FailedLookups.Cases) == 0 || len(m.NoKey.Keys) == 0 ||
		len(m.LongAgent.Agents) == 0 || m.BogonWarning.Zoned.IP == "" {
		t.Fatal("a section of the shared cases is empty")
	}
	return data
}

// A stand-in API answering every lookup the same way, keeping what it was asked.
type origin struct {
	mu     sync.Mutex
	paths  []string
	agents []string
	url    string
}

func newOrigin(t *testing.T, status int, headers map[string]string, body any) *origin {
	t.Helper()
	o := &origin{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		o.mu.Lock()
		o.paths = append(o.paths, r.URL.Path)
		o.agents = append(o.agents, r.URL.Query().Get("user_agent"))
		o.mu.Unlock()
		for name, value := range headers {
			w.Header().Set(name, value)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}))
	t.Cleanup(server.Close)
	o.url = server.URL
	return o
}

func visit(handler http.Handler, address string, headers map[string]string) int {
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = net.JoinHostPort(address, "40000")
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response.Code
}

func TestSharedConditionsFromAPublicPeer(t *testing.T) {
	for _, c := range shared(t).Middleware.Conditions {
		if c.Bogon != "" {
			continue
		}
		t.Run(c.Name, func(t *testing.T) {
			ip, _ := c.Body["ip"].(string)
			api := newOrigin(t, http.StatusOK, nil, c.Body)
			log := &recorder{}
			handler := mounted(t, middleware.Options[*gin.Context]{
				APIKey: "key", BaseURL: api.url, BlockCondition: toConditions(t, c.Condition),
				Logger: slog.New(log),
			})

			status := visit(handler, ip, nil)

			want := http.StatusOK
			if c.Expect.Blocked {
				want = http.StatusForbidden
			}
			if status != want || len(api.paths) != 1 || api.paths[0] != "/"+ip {
				t.Errorf("status = %d after asking %q, want %d after /%s (%s)", status, api.paths, want, ip, c.Why)
			}
			got := log.seen()
			if len(got) != min(len(c.Expect.Missing), 1) {
				t.Fatalf("logged %q, want %d plan gap (%s)", got, min(len(c.Expect.Missing), 1), c.Why)
			}
			for _, member := range c.Expect.Missing {
				if !strings.Contains(got[0], member) {
					t.Errorf("the warning does not name %q: %s", member, got[0])
				}
			}
		})
	}
}

func TestSharedZonedAddressIsNamedWithoutItsZone(t *testing.T) {
	zoned := shared(t).Middleware.BogonWarning.Zoned
	log := &recorder{}
	handler := mounted(t, middleware.Options[*gin.Context]{
		APIKey: "key", IPSelector: byHeader("X-Client-IP"), Logger: slog.New(log),
	})
	if status := visit(handler, peer, map[string]string{"X-Client-IP": zoned.IP}); status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}
	got := log.seen()
	_, zone, _ := strings.Cut(zoned.IP, "%")
	if len(got) != 1 || !strings.Contains(got[0], zoned.Names) || strings.Contains(got[0], "%") ||
		strings.Contains(got[0], zone) {
		t.Errorf("logged %q, want one warning naming %s without its zone", got, zoned.Names)
	}
}

func TestSharedFailedLookupsAreSaidOnceAMinute(t *testing.T) {
	data := shared(t).Middleware.FailedLookups
	for _, c := range data.Cases {
		for _, failClosed := range []bool{false, true} {
			t.Run(c.Name+map[bool]string{false: " fail open", true: " fail closed"}[failClosed], func(t *testing.T) {
				api := newOrigin(t, c.Status, c.Headers, c.Body)
				log := &recorder{}
				handler := mounted(t, middleware.Options[*gin.Context]{
					APIKey: "key", BaseURL: api.url, BlockCondition: toConditions(t, data.Condition),
					FailClosed: failClosed, Logger: slog.New(log),
				})
				want, outcome := http.StatusOK, "let through"
				if failClosed {
					want, outcome = http.StatusForbidden, "refused"
				}
				for range 3 {
					if status := visit(handler, peer, nil); status != want {
						t.Fatalf("status = %d, want %d", status, want)
					}
				}
				if len(api.paths) != 3 {
					t.Fatalf("asked %d times, want 3", len(api.paths))
				}
				got := log.seen()
				if c.Log == nil {
					if len(got) != 0 {
						t.Errorf("logged %q, want nothing", got)
					}
					return
				}
				level := map[string]slog.Level{"error": slog.LevelError, "warn": slog.LevelWarn}[c.Log.Level]
				if len(got) != 1 || log.levels[0] != level || !strings.Contains(got[0], c.Log.Names) ||
					!strings.Contains(got[0], outcome) {
					t.Fatalf("logged %q at %v, want one %s line naming %s", got, log.levels, c.Log.Level, c.Log.Names)
				}
				for _, said := range c.Body {
					if strings.Contains(got[0], said) || strings.Contains(got[0], peer) {
						t.Errorf("the line holds the answer's or the request's text: %q", got[0])
					}
				}
			})
		}
	}
}

func TestSharedMissingKeyIsSaidWhenBuilt(t *testing.T) {
	data := shared(t).Middleware.NoKey
	for _, key := range data.Keys {
		given := ""
		if key != nil {
			given = *key
		}
		log := &recorder{}
		mounted(t, middleware.Options[*gin.Context]{APIKey: given, Logger: slog.New(log)})
		got := log.seen()
		if len(got) != data.Warnings || log.levels[0] != slog.LevelWarn {
			t.Fatalf("key %q: logged %q, want %d warning", given, got, data.Warnings)
		}
		for _, words := range []string{data.Names, "APIKey", "https://app.vpndetection.io", "never match"} {
			if !strings.Contains(got[0], words) {
				t.Errorf("the warning lacks %q: %s", words, got[0])
			}
		}
	}
}

func TestSharedLongAgentIsCutAndStillBlocked(t *testing.T) {
	long := shared(t).Middleware.LongAgent
	for _, c := range long.Agents {
		t.Run(c.Repeat, func(t *testing.T) {
			agent := c.Prefix + strings.Repeat(c.Repeat, c.Times)
			api := newOrigin(t, http.StatusOK, nil, map[string]any{"ip": long.IP, "is_vpn": true})
			handler := mounted(t, middleware.Options[*gin.Context]{
				APIKey: "key", BaseURL: api.url, BlockCondition: toConditions(t, long.Condition),
				AllowBots: true, Logger: slog.New(&recorder{}),
			})
			if status := visit(handler, long.IP, map[string]string{"User-Agent": agent}); status != http.StatusForbidden {
				t.Errorf("status = %d, want 403", status)
			}
			if len(api.agents) != 1 || api.agents[0] != agent[:c.SentBytes] {
				t.Errorf("sent %d lookups, want one with the agent's first %d bytes", len(api.agents), c.SentBytes)
			}
		})
	}
}

func mounted(t *testing.T, options middleware.Options[*gin.Context]) http.Handler {
	t.Helper()
	handler, err := vpndetectiongin.New(vpndetectiongin.Options{Options: options})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	engine := gin.New()
	if err := engine.SetTrustedProxies(nil); err != nil {
		t.Fatalf("SetTrustedProxies: %v", err)
	}
	engine.GET("/", handler, func(c *gin.Context) { c.Status(http.StatusOK) })
	return engine
}

func byHeader(name string) middleware.IPSelector[*gin.Context] {
	return vpndetectiongin.HeaderIPSelector(name)
}
