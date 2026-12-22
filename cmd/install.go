package cmd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/fivemanage/db-agent/internal/config"
	"github.com/fivemanage/db-agent/internal/enrollment"
	services "github.com/fivemanage/db-agent/internal/service"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// Release builds supply the production endpoint; development may override it.
var defaultAPIURL string
var installAPIURL string
var installServiceOnly bool

const setupTokenEnvironment = "DB_AGENT_SETUP_TOKEN"

var installCmd = &cobra.Command{
	Use:   "install",
	Short: "Register or resume setup and install the agent service",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		setupToken, err := consumeSetupToken()
		if err != nil {
			return err
		}
		path := config.ResolvePath(configPath)
		if installServiceOnly {
			if _, err := config.LoadAgent(path); err != nil {
				return fmt.Errorf("service installation needs a saved enrollment: %w", err)
			}

			return controlService(path, cmd.OutOrStdout(), services.NewController, "install", "start")
		}

		output := newSetupOutput(cmd.OutOrStdout())
		output.title("Arkser database backups", "Connect this server here, then finish setup in your dashboard.")
		output.step(1, 3, "Connect to Arkser")

		settings, err := ensureEnrollment(cmd.Context(), path, installAPIURL, func() (string, error) {
			if setupToken != "" {
				token := setupToken
				setupToken = ""
				return token, nil
			}
			if !term.IsTerminal(int(os.Stdin.Fd())) {
				return "", errors.New("install requires an interactive terminal for hidden token input")
			}

			newSetupOutput(cmd.ErrOrStderr()).ask("Setup token from your dashboard", "hidden")
			token, err := term.ReadPassword(int(os.Stdin.Fd()))
			fmt.Fprintln(cmd.ErrOrStderr())
			if err != nil {
				return "", errors.New("cannot read setup token from terminal")
			}

			return strings.TrimSpace(string(token)), nil
		}, func(ctx context.Context, apiURL, token, version string) (string, error) {
			stop := output.spin("Registering this server")
			defer stop()
			return enrollment.Enroll(ctx, path, apiURL, token, version)
		})
		if err != nil {
			output.fail("Couldn't connect to Arkser.")
			return err
		}

		output.ok("Connected to Arkser")

		// The service starts before the database prompts, so closing this
		// terminal leaves an agent the dashboard can still see and finish.
		output.step(2, 3, "Start the backup service")
		stop := output.spin("Installing and starting the service")
		messages, err := serviceActions(path, services.NewController, "install", "start")
		stop()
		for _, message := range messages {
			output.ok(message)
		}
		if err == nil {
			stop = output.spin("Checking that the service keeps running")
			err = verifyService(cmd.Context(), path, services.NewController)
			stop()
		}
		if err != nil {
			output.fail("The service isn't running. Your registration is saved; fix the problem, then run db-agent install again.")
			return err
		}
		output.ok("Service is running")

		output.step(3, 3, "Connect your database")
		output.note("Your database login is saved on this server only.")
		input := bufio.NewReader(cmd.InOrStdin())
		if settings.Database.Validate() == nil && len(settings.Database.Databases) > 0 {
			output.ok("Using your saved database settings")
			output.note("To change them, run db-agent configure")
			err = configureInstallRestoreAccess(cmd, input, config.DatabaseConfig{})
		} else {
			err = configureLocalDatabase(cmd, input, settings.Database, true)
		}
		if err != nil {
			output.note("The agent is running. Finish the database connection with db-agent configure.")
			return err
		}

		if current, err := config.LoadDiagnostic(path); err == nil {
			if current.Database.Validate() == nil && len(current.Database.Databases) > 0 {
				ensureInstallDumpTool(cmd.Context(), input, cmd.OutOrStdout(), current.Database)
			}
			if current.Validate() == nil {
				output.section("You're all set")
				output.info("Setup is already finished. Check backups in the dashboard or with db-agent status.")
				return nil
			}
		}

		showDashboardSetupNextStep(output)
		output.note(fmt.Sprintf("Dashboard: %s", displayText(settings.APIURL)))
		output.note("You can close this terminal.")
		return nil
	},
}

func showDashboardSetupNextStep(output setupOutput) {
	output.section("Finish setup in your dashboard")
	output.info("Open your database in Arkser. If Arkser has saved a copy of your recovery key, select Finish setup.")
	output.note("If you're keeping your own copy, follow the dashboard's instructions to save the key file off this server, then select Finish setup.")
}

func ensureEnrollment(ctx context.Context, path, apiURL string, readToken func() (string, error), register func(context.Context, string, string, string) (string, error)) (config.Config, error) {
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return config.Config{}, errors.New("existing config must be a regular file; setup will not replace it")
		}

		settings, err := config.LoadDiagnostic(path)
		if err != nil {
			return config.Config{}, err
		}

		if err := settings.ValidateAgent(); err != nil {
			return config.Config{}, fmt.Errorf("existing enrollment is incomplete; setup will not overwrite it: %w", err)
		}

		if apiURL != "" && apiURL != settings.APIURL {
			return config.Config{}, errors.New("existing config uses a different API URL; setup will not re-enroll or replace credentials")
		}

		return settings, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return config.Config{}, fmt.Errorf("check config path: %w", err)
	}

	if apiURL == "" {
		pending, err := config.LoadPendingEnrollment(path)
		if err == nil {
			apiURL = pending.APIURL
		} else if !errors.Is(err, os.ErrNotExist) {
			return config.Config{}, err
		} else {
			apiURL = defaultAPIURL
		}
	}

	if apiURL == "" {
		return config.Config{}, errors.New("this development build has no production API URL configured; use --api-url for development, or install a release build")
	}

	if err := enrollment.ValidateAPIURL(apiURL); err != nil {
		return config.Config{}, err
	}

	if recovered, err := enrollment.Recover(ctx, path, apiURL, version); err != nil {
		return config.Config{}, err
	} else if recovered {
		return config.LoadDiagnostic(path)
	}

	token, err := readToken()
	if err != nil {
		return config.Config{}, err
	}

	credential, err := register(ctx, apiURL, token, version)
	if err != nil {
		return config.Config{}, fmt.Errorf("register agent: %w", err)
	}

	if err := config.SaveEnrollment(path, apiURL, credential); err != nil {
		if current, loadErr := config.LoadDiagnostic(path); loadErr == nil && current.AgentCredential == credential && current.APIURL == apiURL {
			return current, nil
		}

		return config.Config{}, fmt.Errorf("registration succeeded, but saving the agent credential failed: %w; contact support before generating another setup token", err)
	}

	return config.LoadDiagnostic(path)
}

func consumeSetupToken() (string, error) {
	token := strings.TrimSpace(os.Getenv(setupTokenEnvironment))
	// Clear it before diagnostics, dump clients, or service setup can start child
	// processes. Enrollment alone receives the short-lived setup token.
	if err := os.Unsetenv(setupTokenEnvironment); err != nil {
		return "", errors.New("cannot clear the temporary setup token environment")
	}
	return token, nil
}

func init() {
	installCmd.Flags().StringVar(&installAPIURL, "api-url", "", "override control plane URL for development")
	installCmd.Flags().BoolVar(&installServiceOnly, "service-only", false, "install/start using saved enrollment, without running setup or claiming backup readiness")
	rootCmd.AddCommand(installCmd)
}
