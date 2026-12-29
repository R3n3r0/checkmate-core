//go:build linux

package pluginhost

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
)

// Sonda che dichiara CAP_NET_BIND_SERVICE e riporta le capability del suo
// processo, se riesce ad ascoltare sulla porta 137 (sotto la 1024) e se
// riesce ad aprire un socket raw (CAP_NET_RAW, che non le si concede).
const capProbeSource = `package main

import (
	"context"
	"os"
	"strings"
	"syscall"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type probe struct{}

func (probe) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{Name: "cap-probe", Version: "0.0.1",
		APIVersion: plugincontract.APIVersion, Category: plugincontract.CategoryScan,
		Capabilities: []string{DICHIARATE}}
}

func errno(err error) string {
	if err == nil {
		return "ok"
	}
	return err.Error()
}

func (probe) Execute(_ context.Context, _ plugincontract.Input) (plugincontract.Output, error) {
	data := map[string]any{"uid": float64(os.Getuid())}
	if status, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, line := range strings.Split(string(status), "\n") {
			for _, k := range []string{"CapEff", "CapPrm", "CapBnd", "CapAmb"} {
				if v, ok := strings.CutPrefix(line, k+":"); ok {
					data[k] = strings.TrimSpace(v)
				}
			}
		}
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err == nil {
		err = syscall.Bind(fd, &syscall.SockaddrInet4{Port: 137})
		syscall.Close(fd)
	}
	data["bind137"] = errno(err)
	fd, err = syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_ICMP)
	if err == nil {
		syscall.Close(fd)
	}
	data["raw"] = errno(err)
	return plugincontract.Output{Data: data}, nil
}

func main() { serve.Serve(probe{}) }
`

func capProbe(t *testing.T, dichiarate string) string {
	return buildProbe(t, strings.Replace(capProbeSource, "DICHIARATE", dichiarate, 1))
}

func runCapProbe(t *testing.T, bin string, limits Limits) map[string]any {
	t.Helper()
	runner, err := LoadSubprocessWithLimits(bin, limits)
	if err != nil {
		t.Fatalf("avvio: %v", err)
	}
	defer runner.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := runner.Execute(ctx, plugincontract.Input{})
	if err != nil {
		t.Fatalf("esecuzione: %v", err)
	}
	return out.Data
}

func limitiCap(t *testing.T) Limits {
	limits := DefaultLimits()
	limits.RootDir = t.TempDir()
	if err := os.Chmod(limits.RootDir, 0o755); err != nil {
		t.Fatal(err)
	}
	limits.UID, limits.GID = nobodyID, nobodyID
	return limits
}
