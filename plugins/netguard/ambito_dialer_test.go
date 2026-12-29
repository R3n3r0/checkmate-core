package netguard

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDialerConAmbito(t *testing.T) {
	t.Setenv(EnvBloccaPrivati, "")
	_, porta := server(t, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") })
	ctx := context.Background()

	// Nessun ambito: come prima.
	c, err := Dialer(time.Second).DialContext(ctx, "tcp", "localhost:"+porta)
	if err != nil {
		t.Fatalf("senza ambito: %v", err)
	}
	c.Close()

	// localhost risolve sul loopback, non pubblico: servono anche le voci
	// IP (TestNomeSuIPNonPubblico).
	conAmbito(t, NuovoAmbito([]string{"localhost", "127.0.0.1", "::1"}, AmbitoApplica))
	// Il nome si confronta prima della risoluzione: localhost sì, un nome
	// fuori no, anche se non esiste (non si arriva al DNS).
	c, err = Dialer(time.Second).DialContext(ctx, "tcp", "localhost:"+porta)
	if err != nil {
		t.Fatalf("nome nell'ambito: %v", err)
	}
	c.Close()
	_, err = Dialer(time.Second).DialContext(ctx, "tcp", "fuori.invalid:80")
	if !errors.Is(err, ErrBloccato) || !strings.Contains(err.Error(), "connessione a fuori.invalid rifiutata: fuori dagli ambiti autorizzati") {
		t.Fatalf("nome fuori: %v", err)
	}
	// L'IP letterale del nome non c'è nell'ambito: un nome non autorizza
	// i suoi indirizzi.
	conAmbito(t, NuovoAmbito([]string{"localhost"}, AmbitoApplica))
	if _, err = Dialer(time.Second).DialContext(ctx, "tcp", "127.0.0.2:"+porta); !errors.Is(err, ErrBloccato) {
		t.Fatalf("IP letterale fuori: %v", err)
	}
	conAmbito(t, NuovoAmbito([]string{"localhost", "127.0.0.1", "::1"}, AmbitoApplica))
	// Il net.Dialer interno salta il confronto del nome: il controllo
	// sull'indirizzo risolto confronta l'IP, e rifiuta.
	conAmbito(t, NuovoAmbito([]string{"localhost"}, AmbitoApplica))
	if _, err = Dialer(time.Second).Net().DialContext(ctx, "tcp", "localhost:"+porta); !errors.Is(err, ErrBloccato) {
		t.Fatalf("net.Dialer interno con un nome: %v", err)
	}
	// Le regole di sempre restano: un nome nell'ambito che va su un IP
	// vietato si rifiuta comunque.
	t.Setenv(EnvBloccaPrivati, "1")
	if _, err = Dialer(time.Second).DialContext(ctx, "tcp", "localhost:"+porta); !errors.Is(err, ErrBloccato) || !strings.Contains(err.Error(), EnvBloccaPrivati) {
		t.Fatalf("nome nell'ambito su loopback con il blocco stretto: %v", err)
	}
}

func TestDialerIPENetwork(t *testing.T) {
	t.Setenv(EnvBloccaPrivati, "")
	_, porta := server(t, func(w http.ResponseWriter, _ *http.Request) {})
	ctx := context.Background()
	for _, voce := range []string{"127.0.0.1", "127.0.0.0/24", "::ffff:127.0.0.1"} {
		conAmbito(t, NuovoAmbito([]string{voce}, AmbitoApplica))
		c, err := Dialer(time.Second).DialContext(ctx, "tcp", "127.0.0.1:"+porta)
		if err != nil {
			t.Fatalf("%s: %v", voce, err)
		}
		c.Close()
		// Anche dal net.Dialer interno: l'IP risolto è nell'ambito.
		c, err = Dialer(time.Second).Net().DialContext(ctx, "tcp", "127.0.0.1:"+porta)
		if err != nil {
			t.Fatalf("%s, net.Dialer interno: %v", voce, err)
		}
		c.Close()
		if _, err := Dialer(time.Second).DialContext(ctx, "udp", "127.0.0.2:53"); voce == "127.0.0.1" && !errors.Is(err, ErrBloccato) {
			t.Fatalf("%s: UDP fuori: %v", voce, err)
		}
	}
}

// Un nome autorizzato che risolve verso un indirizzo non pubblico passa solo
// se l'IP sta anche in una voce IP o rete: altrimenti un record DNS di chi
// controlla il dominio porta lo scanner nella rete interna.
func TestNomeSuIPNonPubblico(t *testing.T) {
	t.Setenv(EnvBloccaPrivati, "")
	_, porta := server(t, func(w http.ResponseWriter, _ *http.Request) {})
	ctx := context.Background()
	conAmbito(t, NuovoAmbito([]string{"localhost"}, AmbitoApplica))
	_, err := Dialer(time.Second).DialContext(ctx, "tcp", "localhost:"+porta)
	if !errors.Is(err, ErrBloccato) || !strings.Contains(err.Error(), "localhost risolve verso un indirizzo privato fuori dagli ambiti: aggiungi l'IP o la rete") {
		t.Fatalf("nome su loopback senza voce IP: %v", err)
	}
	// Lo stesso con il proxy dell'esecuzione (CONNECT per nome).
	var segnalati []string
	proxy := NuovoAmbito([]string{"localhost"}, AmbitoApplica)
	d := nuovoDialer(time.Second, func() *Ambito { return proxy }, func(h string, _ bool) { segnalati = append(segnalati, h) })
	if _, err := d.DialContext(ctx, "tcp4", "localhost:"+porta); !errors.Is(err, ErrBloccato) || !slices.Equal(segnalati, []string{"localhost -> 127.0.0.1 (indirizzo privato)"}) {
		t.Fatalf("dialer del proxy: %v %v", err, segnalati)
	}
	// Con la rete nell'ambito passa.
	conAmbito(t, NuovoAmbito([]string{"localhost", "127.0.0.0/16"}, AmbitoApplica))
	c, err := Dialer(time.Second).DialContext(ctx, "tcp4", "localhost:"+porta)
	if err != nil {
		t.Fatalf("nome su loopback con la rete nell'ambito: %v", err)
	}
	c.Close()
	// In registra passa e si segnala.
	segnalati = nil
	solo := NuovoAmbito([]string{"localhost"}, AmbitoRegistra)
	d = nuovoDialer(time.Second, func() *Ambito { return solo }, func(h string, passata bool) {
		if passata {
			segnalati = append(segnalati, h)
		}
	})
	c, err = d.DialContext(ctx, "tcp4", "localhost:"+porta)
	if err != nil || !slices.Equal(segnalati, []string{"localhost -> 127.0.0.1 (indirizzo privato)"}) {
		t.Fatalf("registra: %v %v", err, segnalati)
	}
	c.Close()

	for _, ip := range []string{"10.99.0.10", "172.16.0.1", "192.168.1.1", "127.0.0.1", "100.64.0.1", "169.254.1.1", "0.1.2.3", "fd00::1", "::1", "fe80::1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "224.0.0.1", "255.255.255.255"} {
		if !nonPubblico(netip.MustParseAddr(ip)) {
			t.Errorf("%s: non pubblico", ip)
		}
	}
	for _, ip := range []string{"8.8.8.8", "93.184.216.34", "2606:4700::1111", "64:ff9b::808:808"} {
		if nonPubblico(netip.MustParseAddr(ip)) {
			t.Errorf("%s: pubblico", ip)
		}
	}
}

// PerNome vale solo per gli indirizzi indicati, e un indirizzo non
// pubblico vuole comunque la voce IP o rete.
func TestPerNome(t *testing.T) {
	t.Setenv(EnvBloccaPrivati, "")
	_, porta := server(t, func(w http.ResponseWriter, _ *http.Request) {})
	ctx := context.Background()
	lo := netip.MustParseAddr("127.0.0.1")
	conAmbito(t, NuovoAmbito([]string{"web.example.com", "127.0.0.1"}, AmbitoApplica))
	a := AmbitoCorrente()
	c, err := Dialer(time.Second).DialContext(PerNome(ctx, "web.example.com", lo), "tcp", "127.0.0.1:"+porta)
	if err != nil {
		t.Fatalf("IP del nome nell'ambito: %v", err)
	}
	c.Close()
	// Fuori dalla rete: un IP del nome pubblico passa, uno privato no, un
	// IP che non e' del nome (un redirect a un IP letterale) no.
	conAmbito(t, NuovoAmbito([]string{"web.example.com"}, AmbitoApplica))
	a = AmbitoCorrente()
	pub := netip.MustParseAddr("93.184.216.34")
	if nomeDiPerNome(PerNome(ctx, "web.example.com", pub), a, pub) != "web.example.com" {
		t.Fatal("IP pubblico del nome: ammesso")
	}
	if nomeDiPerNome(PerNome(ctx, "web.example.com", pub), a, netip.MustParseAddr("93.184.216.35")) != "" {
		t.Fatal("un IP che non e' del nome non e' ammesso")
	}
	if nomeDiPerNome(PerNome(ctx, "web.example.com"), a, pub) != "" {
		t.Fatal("PerNome senza indirizzi non ammette nulla")
	}
	if nomeDiPerNome(PerNome(ctx, "evil.example", pub), a, pub) != "" {
		t.Fatal("un nome fuori non ammette i suoi IP")
	}
	_, err = Dialer(time.Second).DialContext(PerNome(ctx, "web.example.com", lo), "tcp", "127.0.0.1:"+porta)
	if !errors.Is(err, ErrBloccato) || !strings.Contains(err.Error(), "web.example.com risolve verso un indirizzo privato fuori dagli ambiti") {
		t.Fatalf("IP privato del nome senza voce IP: %v", err)
	}
	_, err = Dialer(time.Second).DialContext(PerNome(ctx, "web.example.com", pub), "tcp", "127.0.0.1:"+porta)
	if !errors.Is(err, ErrBloccato) || !strings.Contains(err.Error(), "connessione a 127.0.0.1 rifiutata: fuori dagli ambiti autorizzati") {
		t.Fatalf("IP che non e' del nome: %v", err)
	}
	// Anche dal net.Dialer interno, che salta DialContext.
	_, err = Dialer(time.Second).Net().DialContext(PerNome(ctx, "web.example.com", lo), "tcp", "127.0.0.1:"+porta)
	if !errors.Is(err, ErrBloccato) || !strings.Contains(err.Error(), "indirizzo privato") {
		t.Fatalf("net.Dialer interno con PerNome: %v", err)
	}
}
