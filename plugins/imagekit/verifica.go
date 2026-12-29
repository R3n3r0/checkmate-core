package imagekit

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/netguard"
)

// Risolvi e' sostituibile nei test, che non devono fare DNS.
var Risolvi = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// VerificaHost applica le regole di netguard a un host prima di lanciare uno
// strumento che apre le connessioni da se': un riferimento che punta ai
// metadata cloud (o, con NETGUARD_BLOCK_PRIVATE, alla rete interna) va
// rifiutato prima. E' un controllo sul nome risolto ora: lo strumento
// risolvera' di nuovo, e per questo il suo traffico passa anche dal proxy
// netguard.
func VerificaHost(ctx context.Context, h string) error {
	if h == "" {
		return nil
	}
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(h); err == nil {
		ips = []netip.Addr{ip}
	} else {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		ips, err = Risolvi(ctx, h)
		if err != nil {
			return fmt.Errorf("registry %s non risolto: %v", h, netguard.SenzaURL(err))
		}
	}
	for _, ip := range ips {
		if err := netguard.Verifica(ip.Unmap()); err != nil {
			return fmt.Errorf("registry %s rifiutato: %w", h, err)
		}
	}
	return nil
}

// VerificaRegistry e' VerificaHost sull'host del registry del riferimento
// (registry-1.docker.io per Docker Hub).
func VerificaRegistry(ctx context.Context, r Riferimento) error {
	h := r.HostAPI()
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	return VerificaHost(ctx, strings.Trim(h, "[]"))
}
