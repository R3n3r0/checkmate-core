package notifier

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/plugins/netguard"
)

// TestInvioWebhookArrivaConCorpo: la notifica arriva all'httptest con il
// corpo giusto, e il segreto (la URL da url_env) non compare nel corpo.
func TestInvioWebhookArrivaConCorpo(t *testing.T) {
	t.Setenv("NETGUARD_BLOCK_PRIVATE", "")
	var ricevuto []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ricevuto, _ = io.ReadAll(io.LimitReader(r.Body, 1<<20))
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	t.Setenv("NOTIFY_WEBHOOK_URL", srv.URL+"/hook?token=segretissimo")

	n := notifierConBase("https://c.example")
	cfg := Config{Enabled: true, Channel: CanaleWebhook, URLEnv: "NOTIFY_WEBHOOK_URL", OnOpen: true}
	cfg.Normalizza()
	dest, err := n.consegna(context.Background(), cfg, snapDiProva(), eventoApertura)
	if err != nil {
		t.Fatalf("consegna: %v", err)
	}
	if !strings.HasPrefix(dest, "http://") {
		t.Fatalf("destinazione oscurata inattesa: %s", dest)
	}
	if len(ricevuto) == 0 {
		t.Fatal("nessun corpo ricevuto")
	}
	var p map[string]any
	if err := json.Unmarshal(ricevuto, &p); err != nil {
		t.Fatalf("corpo non JSON: %s", ricevuto)
	}
	if p["rule"] != "db:3" {
		t.Fatalf("rule: %v", p["rule"])
	}
	if strings.Contains(string(ricevuto), "segretissimo") {
		t.Fatalf("il segreto della URL non deve finire nel corpo: %s", ricevuto)
	}
}

// TestSSRFMetadataBloccato: una destinazione che risolve a 169.254.169.254 è
// bloccata da netguard, e il segreto (la URL) non compare nell'errore.
func TestSSRFMetadataBloccato(t *testing.T) {
	t.Setenv("NETGUARD_BLOCK_PRIVATE", "")
	t.Setenv("NOTIFY_WEBHOOK_URL", "https://169.254.169.254/hook?token=segretissimo")

	n := notifierConBase("")
	cfg := Config{Enabled: true, Channel: CanaleWebhook, URLEnv: "NOTIFY_WEBHOOK_URL", OnOpen: true}
	cfg.Normalizza()
	_, err := n.consegna(context.Background(), cfg, snapDiProva(), eventoApertura)
	if err == nil {
		t.Fatal("atteso errore di blocco")
	}
	if !errors.Is(err, netguard.ErrBloccato) {
		t.Fatalf("atteso ErrBloccato, ho: %v", err)
	}
	if strings.Contains(err.Error(), "segretissimo") || strings.Contains(err.Error(), "169.254.169.254/hook") {
		t.Fatalf("l'errore non deve contenere il segreto: %v", err)
	}
}

// TestProvaEsito: Prova ritorna un esito con il canale e la destinazione
// oscurata.
func TestProvaEsito(t *testing.T) {
	t.Setenv("NETGUARD_BLOCK_PRIVATE", "")
	ok := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if strings.Contains(string(b), "policy_approval") {
			ok <- struct{}{}
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	t.Setenv("NOTIFY_WEBHOOK_URL", srv.URL)
	n := notifierConBase("")
	cfg := Config{Enabled: true, Channel: CanaleWebhook, URLEnv: "NOTIFY_WEBHOOK_URL", OnOpen: true}
	cfg.Normalizza()
	esito := n.Prova(context.Background(), cfg)
	if !esito.OK {
		t.Fatalf("prova non riuscita: %+v", esito)
	}
	if esito.Channel != CanaleWebhook {
		t.Fatalf("canale: %s", esito.Channel)
	}
	select {
	case <-ok:
	default:
		t.Fatal("il server non ha ricevuto il messaggio di prova")
	}
}

// TestConfigDisattivataNonInvia: con la config spenta l'invio è un no-op.
func TestConfigDisattivataNonInvia(t *testing.T) {
	chiamato := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chiamato = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	t.Setenv("NOTIFY_WEBHOOK_URL", srv.URL)
	n := Nuovo(func() (Config, error) {
		c := Config{Enabled: false, Channel: CanaleWebhook, URLEnv: "NOTIFY_WEBHOOK_URL", OnOpen: true}
		c.Normalizza()
		return c, nil
	}, "")
	n.NotificaApertura(snapDiProva())
	time.Sleep(50 * time.Millisecond)
	if chiamato {
		t.Fatal("la config spenta non deve inviare")
	}
}
