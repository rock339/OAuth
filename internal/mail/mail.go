// Package mail delivers transactional messages (address verification, password
// reset). The default sender writes to the service log, which is convenient in
// development and deliberately replaceable: implement Sender with an SMTP or
// API client and inject it via server.WithEmailSender.
package mail

import (
	"context"
	"log/slog"
)

// Message is a single outbound email.
type Message struct {
	To      string
	Subject string
	Text    string
}

// Sender delivers a message. Implementations must return an error when the
// message was not accepted for delivery.
type Sender interface {
	Send(ctx context.Context, m Message) error
}

// LogSender writes the full message (including one-time links) to the log.
// It must not be used where logs are shipped to a third party.
type LogSender struct {
	Logger *slog.Logger
}

// NewLogSender builds the development sender.
func NewLogSender(logger *slog.Logger) *LogSender {
	if logger == nil {
		logger = slog.Default()
	}
	return &LogSender{Logger: logger}
}

// Send implements Sender.
func (s *LogSender) Send(ctx context.Context, m Message) error {
	s.Logger.LogAttrs(ctx, slog.LevelInfo, "outbound email (log sender)",
		slog.String("to", m.To),
		slog.String("subject", m.Subject),
		slog.String("body", m.Text),
	)
	return nil
}
