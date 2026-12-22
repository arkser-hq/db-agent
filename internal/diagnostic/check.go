package diagnostic

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/fivemanage/db-agent/internal/config"
	"github.com/fivemanage/db-agent/internal/database"
	"github.com/fivemanage/db-agent/internal/enrollment"
	"github.com/fivemanage/db-agent/internal/key"
)

func Run(ctx context.Context, settings config.Config) []database.Check {
	return RunReport(ctx, settings).Checks
}

type Report struct {
	Checks  []database.Check
	Driver  string
	Version string
}

func RunReport(ctx context.Context, settings config.Config) Report {
	configCheck := database.Check{Name: "Config", Passed: true, Message: "Configuration is valid."}
	if err := settings.ValidateBackupSettings(); err != nil {
		configCheck.Passed, configCheck.Message = false, err.Error()+"; complete local setup in the config file."
	}

	report := database.Inspect(ctx, settings.Database)
	_, tooling := database.DetectTools(ctx, report.Driver, report.Version)
	checks := append([]database.Check{configCheck}, report.Checks...)

	return Report{Checks: append(checks, tooling, checkRecoveryKey(settings.Encryption), CheckAPI(ctx, settings.APIURL)), Driver: report.Driver, Version: report.Version}
}

func checkRecoveryKey(settings config.EncryptionConfig) database.Check {
	check := database.Check{Name: "Recovery key"}
	if strings.TrimSpace(settings.KeyFile) == "" {
		if settings.KeyID != "" || settings.KeyAcknowledged {
			check.Message = "The recovery key file path is missing. Restore the original key and its path in the private config."
		} else {
			check.Message = "The key isn't ready yet. Connect your database, then return to its Arkser dashboard page to finish setup."
		}
		return check
	}

	k, err := key.Load(settings.KeyFile)
	switch {
	case errors.Is(err, os.ErrNotExist):
		check.Message = "The recovery key file is missing. Restore the original key file. Do not generate a replacement."
	case err != nil:
		check.Message = "The recovery key file couldn't be read or is invalid. Check its permissions and make sure the agent can read it. Keep the original file."
	case settings.KeyID != k.ID():
		check.Message = "The recovery key doesn't match the saved key. Restore the original file before continuing."
	case !settings.KeyAcknowledged:
		check.Message = "The key is already on this server. Open your database in Arkser. If Arkser has saved a copy, select Finish setup. Otherwise, save the key file off this server, then select Finish setup."
	default:
		check.Passed, check.Message = true, "Recovery key is valid and confirmed."
	}
	return check
}

// Reachability deliberately sends neither database settings nor an agent
// credential. Authentication/heartbeat health is a separate protocol check.
func CheckAPI(ctx context.Context, apiURL string) database.Check {
	check := database.Check{Name: "Control-plane reachability"}
	if err := enrollment.ValidateAPIURL(apiURL); err != nil {
		check.Message = err.Error()
		return check
	}

	probeURL := strings.TrimRight(apiURL, "/") + "/api/v1/agent/register"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
	if err != nil {
		check.Message = "Invalid API URL; check api_url in local config."
		return check
	}

	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(req)
	if err != nil {
		check.Message = "Cannot reach the control plane; check api_url, outbound network access, TLS certificates, and firewall settings."
		return check
	}
	defer response.Body.Close()

	if response.StatusCode >= 300 && response.StatusCode < 400 {
		//check.Message = "Control plane redirected the request; configure the final API base URL (redirects are not followed)."
		check.Message = fmt.Sprintf("Control plane redirected the request; configure the final API base URL (%s).", apiURL)
		return check
	}

	if response.StatusCode >= 500 {
		check.Message = fmt.Sprintf("Control plane returned HTTP %d; retry later or check the API service.", response.StatusCode)
		return check
	}
	if response.StatusCode == http.StatusNotFound || response.StatusCode == http.StatusMethodNotAllowed {
		check.Message = "Agent API endpoint not found; configure api_url as the dashboard base URL without /api or /api/v1, and verify the agent routes are deployed."
		return check
	}

	check.Passed, check.Message = true, fmt.Sprintf("API host reached (HTTP %d); agent authentication is not checked by this probe.", response.StatusCode)

	return check
}
