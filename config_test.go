package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestStartupRequiresNonemptyConfig(t *testing.T) {
	if os.Getenv("GO_WANT_CONFIG_TEST") == "1" {
		main()
		return
	}

	config := []string{
		"AUTHDOMAIN=https://example.cloudflareaccess.com",
		"POLICYAUD=test-audience",
		"FORWARDHEADER=X-WEBAUTH-USER",
		"FORWARDHOST=127.0.0.1:3000",
		"ADDR=127.0.0.1:0",
		"GO_WANT_CONFIG_TEST=1",
	}

	for i := 0; i < 5; i++ {
		name := strings.SplitN(config[i], "=", 2)[0]
		for _, value := range []string{"", " \t "} {
			t.Run(name+"="+value, func(t *testing.T) {
				env := append([]string(nil), config...)
				env[i] = name + "=" + value
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestStartupRequiresNonemptyConfig$")
				cmd.Env = env
				output, err := cmd.CombinedOutput()
				if ctx.Err() != nil {
					t.Fatalf("proxy started with empty %s instead of exiting: %s", name, output)
				}
				var exitError *exec.ExitError
				if !errors.As(err, &exitError) || exitError.ExitCode() != 1 {
					t.Fatalf("expected exit status 1, got %v: %s", err, output)
				}
				if !strings.Contains(string(output), name+" must not be empty") {
					t.Fatalf("expected a diagnostic naming %s: %s", name, output)
				}
			})
		}
	}

	t.Run("valid config with no additional headers", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestStartupRequiresNonemptyConfig$")
		cmd.Env = config
		output, err := cmd.CombinedOutput()
		if ctx.Err() == nil || !strings.Contains(string(output), "Listening on 127.0.0.1:0") {
			t.Fatalf("expected valid config to start the proxy, got %v: %s", err, output)
		}
	})
}
