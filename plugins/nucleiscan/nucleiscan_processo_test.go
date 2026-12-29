package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/netguard"
)

// --- nuclei finto -----------------------------------------------------------

// Con un processo vero: uno script che fa da nuclei registra argomenti e HOME
// e stampa il fixture. Verifica l'ambiente minimo, la HOME temporanea rimossa
// a fine esecuzione e il percorso completo fino ai finding.
func TestNucleiFinto(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("serve /bin/sh")
	}
	dir := t.TempDir()
	registro := filepath.Join(dir, "registro.txt")
	fix, _ := filepath.Abs("testdata/risultati.jsonl")
	script := "#!/bin/sh\n" +
		"printf '%s\\n' \"$@\" > '" + registro + "'\n" +
		"printf 'HOME=%s\\n' \"$HOME\" >> '" + registro + "'\n" +
		"printf 'SEGRETO=%s\\n' \"$NUCLEI_SEGRETO\" >> '" + registro + "'\n" +
		"cat '" + fix + "'\n"
	if err := os.WriteFile(filepath.Join(dir, "nuclei"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("NUCLEI_SEGRETO", "non-deve-arrivare")

	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	vecchia := dirTemplate
	dirTemplate = t.TempDir()
	defer func() { dirTemplate = vecchia }()

	out, err := esegui(t, `{"target":"`+srv.URL+`","tags":["cve"]}`)
	if err != nil {
		t.Fatal(err)
	}
	if fs, _ := out.Data[plugincontract.FindingsPort].([]any); len(fs) != 6 {
		t.Fatalf("findings = %v", out.Data[plugincontract.FindingsPort])
	}
	reg, err := os.ReadFile(registro)
	if err != nil {
		t.Fatal(err)
	}
	righe := strings.Split(strings.TrimSpace(string(reg)), "\n")
	if !slices.Contains(righe, "-no-interactsh") || !slices.Contains(righe, "-tags=cve") || !slices.Contains(righe, "-target="+srv.URL) {
		t.Errorf("argomenti: %v", righe)
	}
	if !slices.Contains(righe, "SEGRETO=") {
		t.Error("una variabile d'ambiente non necessaria e' arrivata a nuclei")
	}
	var casa string
	for _, r := range righe {
		if strings.HasPrefix(r, "HOME=") {
			casa = strings.TrimPrefix(r, "HOME=")
		}
	}
	if casa == "" || casa == os.Getenv("HOME") || !strings.Contains(casa, "nuclei-home-") {
		t.Errorf("HOME = %q", casa)
	}
	if _, err := os.Stat(casa); !os.IsNotExist(err) {
		t.Errorf("la HOME temporanea %s non e' stata rimossa", casa)
	}
}

// Un output senza fine viene interrotto al limite e il processo terminato.
func TestEseguiLimitatoInterrompeIlProcesso(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("serve yes")
	}
	if _, err := exec.LookPath("yes"); err != nil {
		t.Skip("yes non disponibile")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	inizio := time.Now()
	_, _, err := eseguiLimitato(ctx, 1<<20, "yes", "")
	if !errors.Is(err, errOutputTroppoGrande) {
		t.Fatalf("atteso errOutputTroppoGrande, ottenuto %v", err)
	}
	if time.Since(inizio) > 10*time.Second {
		t.Fatal("il processo non e' stato terminato al superamento del limite")
	}
}

func TestBufferLimitato(t *testing.T) {
	chiamate := 0
	b := &bufferLimitato{max: 10, alSuperamento: func() { chiamate++ }}
	if n, err := b.Write([]byte("0123456789")); n != 10 || err != nil {
		t.Fatalf("scrittura entro il limite: %d %v", n, err)
	}
	for i := 0; i < 2; i++ {
		if _, err := b.Write([]byte("x")); !errors.Is(err, errOutputTroppoGrande) {
			t.Fatalf("atteso errOutputTroppoGrande, ottenuto %v", err)
		}
	}
	if chiamate != 1 {
		t.Fatalf("alSuperamento chiamata %d volte", chiamate)
	}
	s := &bufferLimitato{max: 4, scarta: true}
	if n, err := s.Write([]byte("abcdef")); n != 6 || err != nil || s.buf.String() != "abcd" {
		t.Fatalf("stderr: %d %v %q", n, err, s.buf.String())
	}
}

// Con netguard_proxy la URL del proxy arriva a eseguiNuclei, non in argv, e
// non esce dagli errori. Senza il proxy dell'host nuclei non parte.
func TestNetguardProxy(t *testing.T) {
	t.Setenv(netguard.EnvBloccaPrivati, "")
	if !(nucleiscan{}).Manifest().NetguardProxy {
		t.Fatal("il manifest non chiede il proxy netguard")
	}
	proxy := "http://checkmate:tok3n-del-proxy@127.0.0.1:41234"
	var ricevuto string
	var args []string
	srv := ambienteTest(t, nil)
	eseguiNuclei = func(_ context.Context, a []string, p string) ([]byte, []byte, error) {
		ricevuto, args = p, a
		return nil, []byte("[FTL] proxyconnect " + proxy + ": Forbidden"), errors.New("exit status 1")
	}
	cfg := json.RawMessage(`{"target":"` + srv.URL + `","netguard_proxy":true}`)
	_, err := nucleiscan{}.Execute(context.Background(), plugincontract.Input{Config: cfg, Proxy: proxy})
	if err == nil || strings.Contains(err.Error(), "tok3n") {
		t.Fatalf("errore: %v", err)
	}
	if ricevuto != proxy {
		t.Fatalf("proxy passato a nuclei: %q", ricevuto)
	}
	for _, a := range args {
		if strings.Contains(a, "tok3n") {
			t.Fatalf("credenziale del proxy in argv: %v", args)
		}
	}

	// Senza proxy dall'host: errore, nuclei non eseguito.
	ricevuto, args = "", nil
	if _, err := (nucleiscan{}).Execute(context.Background(), plugincontract.Input{Config: cfg}); err == nil || args != nil {
		t.Fatalf("eseguito senza proxy: %v %v", err, args)
	}
	// Una URL che non e' un proxy netguard e' rifiutata.
	if _, err := (nucleiscan{}).Execute(context.Background(), plugincontract.Input{Config: cfg, Proxy: "http://u:p@proxy.example.com:3128"}); err == nil || args != nil {
		t.Fatalf("proxy esterno accettato: %v", err)
	}
	// Senza netguard_proxy il proxy dell'host non si usa.
	_, _ = nucleiscan{}.Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(`{"target":"` + srv.URL + `"}`), Proxy: proxy})
	if ricevuto != "" {
		t.Fatalf("proxy usato senza netguard_proxy: %q", ricevuto)
	}
	// Con il blocco stretto il proxy non si usa.
	t.Setenv(netguard.EnvBloccaPrivati, "1")
	if p, err := proxyNuclei(impostazioni{cfg: config{NetguardProxy: true}}, proxy); p != "" || err != nil {
		t.Fatalf("blocco stretto: %q %v", p, err)
	}
}

// Il file del proxy sta nella HOME temporanea e nuclei lo riceve con -proxy.
func TestEseguiLimitatoFileProxy(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("serve sh")
	}
	proxy := "http://checkmate:tok3n@127.0.0.1:41234"
	// sh -c 'script' -proxy=<file>: l'argomento aggiunto diventa $0.
	out, _, err := eseguiLimitato(context.Background(), 1<<20, "sh", proxy, "-c", `f="${0#-proxy=}"; case "$f" in "$HOME"/*) cat "$f";; *) echo fuori;; esac`)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(out)) != proxy {
		t.Fatalf("contenuto del file del proxy: %q", out)
	}
}
