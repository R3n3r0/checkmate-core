package main

import (
	"context"
	"errors"
	"strings"

	"go-va-continous-scanner/plugins/netguard"
)

// pulisci toglie la URL dagli errori e accorcia i blocchi di netguard.
func pulisci(err error) string {
	err = netguard.SenzaURL(err)
	s := err.Error()
	if errors.Is(err, netguard.ErrBloccato) {
		if i := strings.Index(s, netguard.ErrBloccato.Error()); i >= 0 {
			return s[i:]
		}
	}
	if errors.Is(err, context.DeadlineExceeded) || strings.Contains(s, "deadline exceeded") || strings.Contains(s, "Client.Timeout") {
		return "tempo scaduto"
	}
	return tronca(s, 300)
}

func tronca(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
