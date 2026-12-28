package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadEnvFile(t *testing.T) {
	const existingKey = "EPAY_TEST_ENV_EXISTING_VAR"
	const newKey = "EPAY_TEST_ENV_NEW_VAR"
	const quotedKey = "EPAY_TEST_ENV_QUOTED_VAR"
	t.Setenv(existingKey, "from-process")
	_ = os.Unsetenv(newKey)
	_ = os.Unsetenv(quotedKey)
	t.Cleanup(func() {
		_ = os.Unsetenv(newKey)
		_ = os.Unsetenv(quotedKey)
	})

	path := filepath.Join(t.TempDir(), "env.txt")
	content := "# comment\n\n" +
		existingKey + "=from-file\n" +
		"export " + newKey + "=value-from-file\n" +
		quotedKey + "=\"quoted value\"\n" +
		"PATH_PREFIX=/epay\n" +
		"BASE_URL=https://pay.example.com/epay\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write env file: %v", err)
	}
	t.Setenv("PATH_PREFIX", "")
	t.Setenv("BASE_URL", "")
	if err := os.Unsetenv("PATH_PREFIX"); err != nil {
		t.Fatalf("unset PATH_PREFIX: %v", err)
	}
	if err := os.Unsetenv("BASE_URL"); err != nil {
		t.Fatalf("unset BASE_URL: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Unsetenv("PATH_PREFIX")
		_ = os.Unsetenv("BASE_URL")
	})

	if err := loadEnvFile(path); err != nil {
		t.Fatalf("loadEnvFile: %v", err)
	}
	if got := os.Getenv(existingKey); got != "from-process" {
		t.Fatalf("existing env var was overwritten: %q", got)
	}
	if got := os.Getenv(newKey); got != "value-from-file" {
		t.Fatalf("new env var = %q", got)
	}
	if got := os.Getenv(quotedKey); got != "quoted value" {
		t.Fatalf("quoted env var = %q", got)
	}
	if got := os.Getenv("PATH_PREFIX"); got != "/epay" {
		t.Fatalf("PATH_PREFIX = %q", got)
	}
	if got := os.Getenv("BASE_URL"); got != "https://pay.example.com/epay" {
		t.Fatalf("BASE_URL = %q", got)
	}
}

func TestLoadEnvFileRejectsMalformedLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.txt")
	if err := os.WriteFile(path, []byte("NOT_A_PAIR\n"), 0o600); err != nil {
		t.Fatalf("write bad env: %v", err)
	}
	if err := loadEnvFile(path); err == nil {
		t.Fatal("malformed env line should fail")
	}
	if err := os.WriteFile(path, []byte("BAD-KEY=value\n"), 0o600); err != nil {
		t.Fatalf("write bad key env: %v", err)
	}
	if err := loadEnvFile(path); err == nil {
		t.Fatal("invalid env key should fail")
	}
}
