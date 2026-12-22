package diagnostic

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fivemanage/db-agent/internal/config"
	"github.com/fivemanage/db-agent/internal/key"
)

func TestAPIReachabilityDoesNotSendSecrets(t *testing.T) {
	for _, status := range []int{200, 401, 404, 405, 503, 302} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/api/v1/agent/register" {
					t.Error("probe did not request the unauthenticated agent endpoint")
				}
				if r.Header.Get("Authorization") != "" || r.ContentLength > 0 || r.URL.RawQuery != "" {
					t.Error("probe sent credentials or payload")
				}
				w.WriteHeader(status)
				w.Write([]byte("never-print-this"))
			}))
			defer server.Close()
			check := CheckAPI(context.Background(), server.URL)
			want := status < 300 || status >= 400 && status < 500 && status != 404 && status != 405
			if check.Passed != want || strings.Contains(check.Message, "never-print-this") {
				t.Fatalf("check=%+v", check)
			}
		})
	}
}

func TestAPIReachabilityIgnoresDashboardRootRedirect(t *testing.T) {
	for _, prefix := range []string{"", "/", "/base/"} {
		t.Run(prefix, func(t *testing.T) {
			endpoint := strings.TrimRight(prefix, "/") + "/api/v1/agent/register"
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != endpoint {
					http.Redirect(w, r, "/login", http.StatusTemporaryRedirect)
					return
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer server.Close()
			if check := CheckAPI(context.Background(), server.URL+prefix); !check.Passed {
				t.Fatalf("dashboard redirect blocked the agent probe: %+v", check)
			}
		})
	}
}

func TestAPIReachabilityRejectsAgentEndpointRedirect(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agent/register" {
			t.Error("probe followed the endpoint redirect")
		}
		http.Redirect(w, r, "/login", http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	if check := CheckAPI(context.Background(), server.URL); check.Passed || !strings.Contains(check.Message, "redirected") {
		t.Fatalf("endpoint redirect was not rejected: %+v", check)
	}
}

func TestAPIReachabilityRejectsDuplicatedAPIPrefix(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/agent/register" {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	if check := CheckAPI(context.Background(), server.URL+"/api"); check.Passed || !strings.Contains(check.Message, "without /api") {
		t.Fatalf("duplicated API prefix was not rejected: %+v", check)
	}
}

func TestAPIRejectsUnsafeURLsAndRedactsErrors(t *testing.T) {
	for _, value := range []string{"https://user:never-print-this@example.com", "http://example.com", "https://example.com/?key=never-print-this"} {
		check := CheckAPI(context.Background(), value)
		if check.Passed || strings.Contains(check.Message, "never-print-this") {
			t.Fatalf("check=%+v", check)
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.Close()
	if CheckAPI(context.Background(), server.URL).Passed {
		t.Fatal("unreachable API passed")
	}
}

func TestKeyAccess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "encryption.key")
	if checkRecoveryKey(config.EncryptionConfig{KeyFile: path}).Passed || checkRecoveryKey(config.EncryptionConfig{}).Passed {
		t.Fatal("missing key passed")
	}
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if checkRecoveryKey(config.EncryptionConfig{KeyFile: path}).Passed {
		t.Fatal("empty key passed")
	}
	if err := os.WriteFile(path, []byte("never-print-this"), 0600); err != nil {
		t.Fatal(err)
	}
	check := checkRecoveryKey(config.EncryptionConfig{KeyFile: path})
	if check.Passed || strings.Contains(check.Message, "never-print-this") {
		t.Fatalf("check=%+v", check)
	}
	valid := filepath.Join(t.TempDir(), "encryption.key")
	k, _, err := key.Ensure(valid, true)
	if err != nil {
		t.Fatal(err)
	}
	settings := config.EncryptionConfig{KeyFile: valid, KeyID: k.ID(), KeyAcknowledged: true}
	if check := checkRecoveryKey(settings); !check.Passed || strings.Contains(check.Message, k.RecoveryString()) {
		t.Fatal("valid private key rejected or disclosed")
	}
	if checkRecoveryKey(config.EncryptionConfig{KeyFile: filepath.Dir(path)}).Passed {
		t.Fatal("directory key passed")
	}

	settings.KeyAcknowledged = false
	if check := checkRecoveryKey(settings); check.Passed || !strings.Contains(check.Message, "If Arkser has saved a copy, select Finish setup") || strings.Contains(check.Message, k.RecoveryString()) {
		t.Fatal("unconfirmed key was not reported safely with dashboard instructions")
	}
	settings.KeyID = strings.Repeat("a", 64)
	if check := checkRecoveryKey(settings); check.Passed || !strings.Contains(check.Message, "Restore the original file") || strings.Contains(check.Message, "Finish setup") {
		t.Fatal("mismatched key was treated as waiting for confirmation")
	}
}

func TestRegistrationConfigDoesNotPassDatabaseCheck(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer server.Close()
	checks := Run(context.Background(), config.Config{AgentCredential: "dac_never-print-this", APIURL: server.URL})
	apiPassed, dbFailed := false, false
	for _, check := range checks {
		if strings.Contains(check.Message, "never-print-this") {
			t.Fatal("credential leaked")
		}
		if check.Name == "Control-plane reachability" {
			apiPassed = check.Passed
		}
		if check.Name == "Database connectivity" {
			dbFailed = !check.Passed
		}
	}
	if !apiPassed || !dbFailed {
		t.Fatalf("checks=%+v", checks)
	}
}
