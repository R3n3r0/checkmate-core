package pluginhost

import (
	"slices"
	"testing"
)

func TestFilterEnv(t *testing.T) {
	env := []string{"PATH=/bin", "DB_PASSWORD=x", "NOTIFY_SLACK=y", "NOTIFYX=z", "ANTHROPIC_API_KEY=k", "malformata"}
	got := filterEnv(env, []string{"PATH", "NOTIFY_*", "*"})
	want := []string{"PATH=/bin", "NOTIFY_SLACK=y"}
	if !slices.Equal(got, want) {
		t.Fatalf("filterEnv = %v, atteso %v; un \"*\" da solo non deve autorizzare tutto", got, want)
	}
}
