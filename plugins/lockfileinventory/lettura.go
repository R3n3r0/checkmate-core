package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"go-va-continous-scanner/plugins/netguard"
)

// scarica legge un file da URL attraverso netguard, entro max byte. Gli
// errori non citano la URL.
func scarica(ctx context.Context, hc *http.Client, u *url.URL, max int) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("richiesta non costruibile")
	}
	req.Header.Set("Accept", "*/*")
	req.Header.Set("User-Agent", "checkmate-lockfile-inventory/"+versione)
	resp, err := hc.Do(req)
	if err != nil {
		return nil, netguard.SenzaURL(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("il server ha risposto %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, int64(max)+1))
	if err != nil {
		return nil, netguard.SenzaURL(err)
	}
	if len(b) > max {
		return nil, fmt.Errorf("file oltre max_file_bytes (%d byte)", max)
	}
	return b, nil
}

// leggiMontato legge un file sotto mount_dir: niente collegamenti simbolici
// (potrebbero portare fuori dalla directory), solo file regolari.
func leggiMontato(dir, rel string, max int) ([]byte, error) {
	p := filepath.Join(dir, rel)
	if r, err := filepath.Rel(dir, p); err != nil || r == ".." || strings.HasPrefix(r, "../") {
		return nil, fmt.Errorf("percorso fuori da mount_dir")
	}
	st, err := os.Lstat(p)
	if err != nil {
		return nil, fmt.Errorf("file non leggibile")
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("non e' un file regolare (i collegamenti simbolici non si seguono)")
	}
	if st.Size() > int64(max) {
		return nil, fmt.Errorf("file oltre max_file_bytes (%d byte)", max)
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, fmt.Errorf("file non leggibile")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil || len(b) > max {
		return nil, fmt.Errorf("file non leggibile entro max_file_bytes")
	}
	return b, nil
}
