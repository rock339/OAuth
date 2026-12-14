package metrics

import (
	"strings"
	"testing"
)

func TestCounterAndRender(t *testing.T) {
	t.Parallel()
	r := New()
	r.Inc("auth_login_total", "result", "success")
	r.Inc("auth_login_total", "result", "success")
	r.Inc("http_5xx_total")
	if got := r.Value("auth_login_total", "result", "success"); got != 2 {
		t.Fatalf("value = %d", got)
	}
	if got := r.Value("http_5xx_total"); got != 1 {
		t.Fatalf("plain counter = %d", got)
	}
	out := r.Render()
	if !strings.Contains(out, `auth_login_total{result="success"} 2`) {
		t.Fatalf("render = %s", out)
	}
	if !strings.Contains(out, "http_5xx_total 1") {
		t.Fatalf("render = %s", out)
	}
}

func TestLabelEscaping(t *testing.T) {
	t.Parallel()
	r := New()
	r.Inc("weird_total", "path", "a\"b\\c\n")
	out := r.Render()
	if strings.Count(out, "\n") != 1 {
		t.Fatalf("label newline broke exposition: %q", out)
	}
	if !strings.Contains(out, `path="a\"b\\c\n"`) {
		t.Fatalf("escaping = %q", out)
	}
}

func TestNilRegistry(t *testing.T) {
	t.Parallel()
	var r *Registry
	r.Inc("x")
	if r.Value("x") != 0 || r.Render() != "" {
		t.Fatal("nil registry must be a no-op")
	}
}
