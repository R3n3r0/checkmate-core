package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/netguard"
)

// eseguiNuclei e' sostituibile nei test: il dialogo col processo si prova a
// parte, con un nuclei finto.
//
// proxy e' la URL del proxy netguard, vuota se non si usa: finisce in un file
// della HOME temporanea, letto da nuclei con -proxy, cosi' la credenziale non
// compare in argv.
var eseguiNuclei = func(ctx context.Context, args []string, proxy string) ([]byte, []byte, error) {
	return eseguiLimitato(ctx, maxStdoutNuclei, "nuclei", proxy, args...)
}

// eseguiLimitato esegue il comando tenendo al massimo limite byte di stdout,
// con un ambiente minimo e una HOME temporanea tutta sua: nuclei vi scrive la
// propria configurazione, e non deve leggerne una lasciata da altri ne'
// ereditare variabili (proxy, token) che non gli servono. Al superamento del
// limite il processo viene terminato e si ritorna errOutputTroppoGrande.
func eseguiLimitato(ctx context.Context, limite int, nome, proxy string, args ...string) ([]byte, []byte, error) {
	casa, err := os.MkdirTemp("", "nuclei-home-")
	if err != nil {
		return nil, nil, fmt.Errorf("directory temporanea: %w", err)
	}
	defer os.RemoveAll(casa)
	if proxy != "" {
		file := filepath.Join(casa, "proxy.txt")
		if err := os.WriteFile(file, []byte(proxy+"\n"), 0o600); err != nil {
			return nil, nil, fmt.Errorf("file del proxy: %w", err)
		}
		args = append(args, "-proxy="+file)
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, nome, args...)
	cmd.Env = ambiente(casa)
	cmd.Dir = casa
	cmd.WaitDelay = 5 * time.Second
	stdout := &bufferLimitato{max: limite, alSuperamento: cancel}
	stderr := &bufferLimitato{max: maxStderrNuclei, scarta: true}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err = cmd.Run()
	if stdout.superato {
		return nil, stderr.buf.Bytes(), fmt.Errorf("%w di %d MiB: restringi template o gravità", errOutputTroppoGrande, limite>>20)
	}
	return stdout.buf.Bytes(), stderr.buf.Bytes(), err
}

// ambiente e' l'ambiente di nuclei: PATH e locale, HOME e TMPDIR nella
// directory temporanea dell'esecuzione.
func ambiente(casa string) []string {
	env := []string{"HOME=" + casa, "TMPDIR=" + casa}
	for _, k := range []string{"PATH", "LANG", "LC_ALL", "TZ"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// bufferLimitato accumula fino a max byte. Oltre, con scarta il resto si
// ignora in silenzio; altrimenti la scrittura fallisce e alSuperamento viene
// chiamata una volta.
type bufferLimitato struct {
	buf           bytes.Buffer
	max           int
	scarta        bool
	superato      bool
	alSuperamento func()
}

func (b *bufferLimitato) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) <= b.max {
		return b.buf.Write(p)
	}
	if b.scarta {
		b.buf.Write(p[:b.max-b.buf.Len()])
		return len(p), nil
	}
	if !b.superato {
		b.superato = true
		if b.alSuperamento != nil {
			b.alSuperamento()
		}
	}
	return 0, errOutputTroppoGrande
}

// verificaRete risolve l'host e controlla ogni indirizzo con netguard. nuclei
// apre le connessioni da se', quindi il controllo nel Dialer non lo protegge:
// questo e' il controllo che si puo' fare prima di lanciarlo.
var verificaRete = func(ctx context.Context, host string) error {
	if a, err := netip.ParseAddr(host); err == nil {
		return netguard.Verifica(a)
	}
	ctx, cancel := context.WithTimeout(ctx, timeoutSonda)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return fmt.Errorf("risoluzione di %s fallita: %w", host, errors.Unwrap(err))
	}
	for _, ip := range ips {
		if err := netguard.Verifica(ip); err != nil {
			return err
		}
	}
	return nil
}

// sonda apre una connessione TCP, attraverso netguard, a una delle porte del
// bersaglio. Dice se nuclei ha qualcosa da verificare: un bersaglio che non
// risponde non e' un bersaglio senza vulnerabilita'.
var sonda = func(ctx context.Context, host string, porte []int) (int, error) {
	var ultimo error
	for _, p := range porte {
		d := netguard.Dialer(timeoutSonda)
		c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(p)))
		if err == nil {
			c.Close()
			return p, nil
		}
		ultimo = err
	}
	return 0, ultimo
}

// redirectNegati spegne follow_redirects quando gli ambiti autorizzati
// dell'esecuzione sono in "applica" (docs/DESIGN-POLICY.md §6, passo 6b), e
// ritorna la nota da mostrare, vuota se non ha cambiato nulla. nuclei e'
// RawNetwork: la policy lo fa partire perche' il controllo preventivo del
// bersaglio e' pulito, ma un host in ambito che risponde con un redirect lo
// porterebbe altrove, e i template network, ssl e dns non passano dal proxy
// netguard. Vale anche con netguard_proxy: il redirect resta fuori da cio'
// che la policy ha visto. Come NuovoAmbito, ogni modalita' che non e'
// "registra" vale "applica".
func redirectNegati(imp *impostazioni, s *plugincontract.NetScope) string {
	if !imp.seguiRedirct || s == nil || strings.TrimSpace(s.Mode) == netguard.AmbitoRegistra {
		return ""
	}
	imp.seguiRedirct = false
	return "follow_redirects ignorato: gli ambiti autorizzati del team sono in modalita' applica, nuclei gira con -disable-redirects"
}

// proxyNuclei ritorna la URL del proxy netguard da dare a nuclei, vuota se
// non va usato. Con netguard_proxy e senza blocco stretto il proxy e'
// obbligatorio: una scansione chiesta dentro netguard non parte fuori.
func proxyNuclei(imp impostazioni, proxy string) (string, error) {
	if !imp.cfg.NetguardProxy || netguard.BloccoStretto() {
		return "", nil
	}
	if proxy == "" {
		return "", fmt.Errorf("netguard_proxy richiesto ma l'host non ha avviato il proxy netguard (PLUGIN_NETGUARD_PROXY=0?): nuclei non eseguito")
	}
	if err := netguard.ValidaURLProxy(proxy); err != nil {
		return "", err
	}
	return proxy, nil
}

// senzaProxy toglie da b la URL del proxy e la sua credenziale.
func senzaProxy(b []byte, proxy string) []byte {
	if proxy == "" {
		return b
	}
	segreti := []string{proxy}
	if u, err := url.Parse(proxy); err == nil {
		if pw, ok := u.User.Password(); ok && pw != "" {
			segreti = append(segreti, pw)
		}
	}
	for _, x := range segreti {
		b = bytes.ReplaceAll(b, []byte(x), []byte("***"))
	}
	return b
}
