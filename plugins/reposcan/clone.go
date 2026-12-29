package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/cache"
	"github.com/go-git/go-git/v5/plumbing/transport/client"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
	"github.com/go-git/go-git/v5/storage/filesystem"

	"github.com/go-git/go-billy/v5/osfs"

	"go-va-continous-scanner/plugins/netguard"
)

// Il clone passa dalla difesa SSRF dei plugin, con un tetto ai byte letti
// per esecuzione (vedi tettoScarico): un repository enorme, o un server che
// non smette di mandare dati, ferma il clone invece del plugin.
func init() {
	c := netguard.Client(0)
	c.Transport = &tettoScarico{base: c.Transport}
	client.InstallProtocol("https", githttp.NewClient(c))
	// http non e' ammesso da LeggiRepo; installato comunque con lo stesso
	// client, cosi' nessun percorso di go-git esce senza netguard.
	client.InstallProtocol("http", githttp.NewClient(c))
}

// --- tetto ai byte scaricati ---

type chiaveBudget struct{}

// budget e' il numero di byte che il clone puo' ancora leggere.
type budget struct{ resto atomic.Int64 }

var errOltreScarico = errors.New("repository oltre max_download_mb")

// tettoScarico conta i byte delle risposte contro il budget del contesto
// della richiesta (lo mette clona).
type tettoScarico struct{ base http.RoundTripper }

func (t *tettoScarico) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return resp, err
	}
	if b, ok := req.Context().Value(chiaveBudget{}).(*budget); ok {
		resp.Body = &corpoContato{ReadCloser: resp.Body, b: b}
	}
	return resp, nil
}

type corpoContato struct {
	io.ReadCloser
	b *budget
}

func (c *corpoContato) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	if c.b.resto.Add(-int64(n)) < 0 {
		return n, errOltreScarico
	}
	return n, err
}

// --- clone ---

type opzioniClone struct {
	URL, Dir    string
	Branch, Tag string
	Profondita  int
	MaxByte     int64
	Utente      string
	Token       string
}

// clona e' sostituibile nei test, che non devono fare rete. Il repository
// viene clonato senza checkout (nessun file del repository sul disco, solo
// gli oggetti), solo il riferimento indicato, senza tag e con la storia
// limitata a Profondita commit. Il messaggio di progresso del server
// ("remote: ...") non viene letto.
var clona = func(ctx context.Context, o opzioniClone) (*git.Repository, error) {
	b := &budget{}
	b.resto.Store(o.MaxByte)
	ctx = context.WithValue(ctx, chiaveBudget{}, b)
	if err := os.MkdirAll(o.Dir, 0o700); err != nil {
		return nil, err
	}
	base, err := filepath.EvalSymlinks(o.Dir)
	if err != nil {
		return nil, err
	}
	fs := osfs.New(base, osfs.WithBoundOS())
	storer := filesystem.NewStorage(fs, cache.NewObjectLRUDefault())
	opz := &git.CloneOptions{
		URL: o.URL, NoCheckout: true, SingleBranch: true, Depth: o.Profondita, Tags: git.NoTags,
	}
	switch {
	case o.Branch != "":
		opz.ReferenceName = plumbing.NewBranchReferenceName(o.Branch)
	case o.Tag != "":
		opz.ReferenceName = plumbing.NewTagReferenceName(o.Tag)
	}
	if o.Token != "" {
		opz.Auth = &githttp.BasicAuth{Username: o.Utente, Password: o.Token}
	}
	r, err := git.CloneContext(ctx, storer, nil, opz)
	if err != nil {
		if b.resto.Load() < 0 || errors.Is(err, errOltreScarico) {
			return nil, fmt.Errorf("%w (%d MiB): alza il tetto o abbassa history_depth", errOltreScarico, o.MaxByte>>20)
		}
		return nil, netguard.SenzaURL(err)
	}
	return r, nil
}

// risolvi e' sostituibile nei test, che non devono fare DNS.
var risolvi = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// verificaHost applica netguard all'host del repository prima del clone:
// netguard ricontrolla ogni connessione, qui si ottiene un errore chiaro.
func verificaHost(ctx context.Context, h string) error {
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(h); err == nil {
		ips = []netip.Addr{ip}
	} else {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		ips, err = risolvi(ctx, h)
		if err != nil {
			return fmt.Errorf("host del repository %s non risolto: %v", h, netguard.SenzaURL(err))
		}
	}
	for _, ip := range ips {
		if err := netguard.Verifica(ip.Unmap()); err != nil {
			return fmt.Errorf("host del repository %s rifiutato: %w", h, err)
		}
	}
	return nil
}

func execLookPath(nome string) (string, error) { return exec.LookPath(nome) }
