// Package metrics is a tiny dependency-free counter registry exporting the
// Prometheus text exposition format. It is intentionally process-local: the
// service is documented as a single instance.
package metrics

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// Registry holds named counters with optional labels.
type Registry struct {
	mu       sync.RWMutex
	counters map[string]*atomic.Uint64
}

// New builds an empty registry.
func New() *Registry {
	return &Registry{counters: make(map[string]*atomic.Uint64)}
}

// Inc adds one to the counter identified by name and alternating key/value
// label pairs.
func (r *Registry) Inc(name string, labels ...string) {
	if r == nil || name == "" {
		return
	}
	key := series(name, labels)
	r.mu.RLock()
	counter := r.counters[key]
	r.mu.RUnlock()
	if counter == nil {
		r.mu.Lock()
		if counter = r.counters[key]; counter == nil {
			counter = new(atomic.Uint64)
			r.counters[key] = counter
		}
		r.mu.Unlock()
	}
	counter.Add(1)
}

// Value reads a counter (tests and handlers).
func (r *Registry) Value(name string, labels ...string) uint64 {
	if r == nil {
		return 0
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if counter, ok := r.counters[series(name, labels)]; ok {
		return counter.Load()
	}
	return 0
}

// Render returns the Prometheus text exposition of all counters.
func (r *Registry) Render() string {
	if r == nil {
		return ""
	}
	r.mu.RLock()
	keys := make([]string, 0, len(r.counters))
	for key := range r.counters {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, key := range keys {
		fmt.Fprintf(&b, "%s %d\n", key, r.counters[key].Load())
	}
	return b.String()
}

func series(name string, labels []string) string {
	if len(labels) == 0 {
		return name
	}
	var b strings.Builder
	b.WriteString(name)
	b.WriteByte('{')
	for i := 0; i+1 < len(labels); i += 2 {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(sanitizeLabel(labels[i]))
		b.WriteString(`="`)
		b.WriteString(sanitizeLabel(labels[i+1]))
		b.WriteByte('"')
	}
	b.WriteByte('}')
	return b.String()
}

// sanitizeLabel keeps label names and values from breaking the exposition
// format (no quotes, backslashes or newlines).
func sanitizeLabel(value string) string {
	replacer := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", "")
	return replacer.Replace(value)
}
