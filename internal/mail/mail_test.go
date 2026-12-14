package mail

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
)

func TestLogSenderWritesMessage(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	sender := NewLogSender(logger)
	if err := sender.Send(context.Background(), Message{
		To:      "alice@example.com",
		Subject: "验证邮箱",
		Text:    "https://id.example/verify-email?token=abc",
	}); err != nil {
		t.Fatalf("Send: %v", err)
	}
	out := buf.String()
	for _, want := range []string{"alice@example.com", "验证邮箱", "token=abc"} {
		if !strings.Contains(out, want) {
			t.Fatalf("log output missing %q: %s", want, out)
		}
	}
}

func TestNewLogSenderDefaults(t *testing.T) {
	t.Parallel()
	if sender := NewLogSender(nil); sender.Logger == nil {
		t.Fatal("default logger must be set")
	}
}
