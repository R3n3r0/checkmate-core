package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"sync"
	"time"
)

// browser e' un Chromium avviato con il suo canale DevTools.
type browser struct {
	conn   *cdp
	chiudi func()
	// stderr del browser, per spiegare un avvio fallito.
	stderr func() string
}

// avviaBrowser e' sostituibile nei test, che non hanno Chromium: il crawl si
// prova con un navigatore finto (crawl.go), non con un browser reale.
var avviaBrowser = avviaChromium

func avviaChromium(ctx context.Context, o opzioniBrowser) (*browser, error) {
	profilo, err := os.MkdirTemp("", "browser-crawl-")
	if err != nil {
		return nil, fmt.Errorf("cartella del profilo: %w", err)
	}
	pulisciProfilo := func() { _ = os.RemoveAll(profilo) }
	// Pipe 3: comandi verso Chromium. Pipe 4: risposte ed eventi.
	cmdR, cmdW, err := os.Pipe()
	if err != nil {
		pulisciProfilo()
		return nil, err
	}
	evR, evW, err := os.Pipe()
	if err != nil {
		cmdR.Close()
		cmdW.Close()
		pulisciProfilo()
		return nil, err
	}
	cmd := exec.Command(percorsoChromium, argomenti(o, profilo)...)
	cmd.ExtraFiles = []*os.File{cmdR, evW}
	cmd.Dir = profilo
	// L'ambiente del plugin (gia' filtrato dall'host) senza le variabili di
	// proxy: conta solo --proxy-server. HOME e le cartelle XDG nel profilo.
	cmd.Env = append(ambienteSenzaProxy(os.Environ()),
		"HOME="+profilo, "XDG_CONFIG_HOME="+profilo, "XDG_CACHE_HOME="+profilo, "XDG_RUNTIME_DIR="+profilo)
	err1 := &bufferStderr{max: maxStderr}
	cmd.Stdout = io.Discard
	cmd.Stderr = err1
	cmd.SysProcAttr = attributiProcesso()
	if err := cmd.Start(); err != nil {
		cmdR.Close()
		cmdW.Close()
		evR.Close()
		evW.Close()
		pulisciProfilo()
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("chrome-headless-shell non trovato in %s: il plugin va eseguito nel suo rootfs (immagine Docker con BROWSER_CRAWL=1)", percorsoChromium)
		}
		return nil, fmt.Errorf("avvio di Chromium: %v", err)
	}
	cmdR.Close()
	evW.Close()
	conn := nuovoCDP(evR, cmdW)
	finito := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(finito)
	}()
	var una sync.Once
	chiudi := func() {
		una.Do(func() {
			c, cancel := context.WithTimeout(context.Background(), chiusuraAttesa)
			_, _ = conn.Chiama(c, "", "Browser.close", nil)
			cancel()
			cmdW.Close()
			select {
			case <-finito:
			case <-time.After(chiusuraAttesa):
			}
			// I processi figli (renderer, rete) sono nello stesso gruppo.
			uccidiGruppo(cmd.Process.Pid)
			<-finito
			evR.Close()
			pulisciProfilo()
		})
	}
	// Il browser e' pronto quando risponde al primo comando.
	c, cancel := context.WithTimeout(ctx, avvioMassimo)
	defer cancel()
	if _, err := conn.Chiama(c, "", "Browser.getVersion", nil); err != nil {
		chiudi()
		return nil, fmt.Errorf("Chromium non risponde (%v): %s", err, tronca(err1.String(), 300))
	}
	return &browser{conn: conn, chiudi: chiudi, stderr: err1.String}, nil
}

// ambienteSenzaProxy toglie le variabili di proxy ereditate.
func ambienteSenzaProxy(env []string) []string {
	out := env[:0:0]
	for _, kv := range env {
		switch nome, _, _ := cutUguale(kv); nome {
		case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy":
			continue
		}
		out = append(out, kv)
	}
	return out
}

func cutUguale(s string) (string, string, bool) {
	for i := 0; i < len(s); i++ {
		if s[i] == '=' {
			return s[:i], s[i+1:], true
		}
	}
	return s, "", false
}

// credenzialiProxy estrae utente e token dalla URL del proxy netguard.
func credenzialiProxy(proxy string) (host, utente, token string, err error) {
	u, err := url.Parse(proxy)
	if err != nil || u.User == nil {
		return "", "", "", errors.New("URL del proxy netguard non valida")
	}
	pw, _ := u.User.Password()
	return u.Host, u.User.Username(), pw, nil
}

// bufferStderr tiene i primi max byte dello stderr del browser.
type bufferStderr struct {
	mu  sync.Mutex
	b   []byte
	max int
}

func (b *bufferStderr) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if spazio := b.max - len(b.b); spazio > 0 {
		if len(p) > spazio {
			b.b = append(b.b, p[:spazio]...)
		} else {
			b.b = append(b.b, p...)
		}
	}
	return len(p), nil
}

func (b *bufferStderr) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.b)
}
