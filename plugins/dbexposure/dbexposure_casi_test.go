package main

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/netguard"
)

func TestRedisProtectedMode(t *testing.T) {
	p := avviaTCP(t, (&redisFinto{risposta: "-DENIED Redis is running in protected mode"}).gestisci)
	fs := perChiave(t, esegui(t, map[string]any{"host": "127.0.0.1", "services": []string{"redis"}, "ports": map[string]any{"redis": p}}, nil))
	f := fs["redis/"+strconv.Itoa(p)]
	if f == nil || f["severity"] != "info" || !strings.Contains(f["detail"].(string), "protected mode") {
		t.Fatalf("finding = %v", f)
	}
}

func TestMongoSenzaHello(t *testing.T) {
	m := &mongoFinto{senzaHello: true}
	p := avviaTCP(t, m.gestisci)
	fs := perChiave(t, esegui(t, map[string]any{"host": "127.0.0.1", "services": []string{"mongodb"}, "ports": map[string]any{"mongodb": p}}, nil))
	if f := fs["mongodb/"+strconv.Itoa(p)]; f == nil || f["severity"] != "critical" {
		t.Fatalf("finding = %v", f)
	}
	if m.comandi[1] != "isMaster" {
		t.Errorf("comandi = %v", m.comandi)
	}
}

// Porta chiusa e porta che parla un altro protocollo: nessun finding, ma
// l'host ha risposto e la lista (vuota) va emessa.
func TestChiusoEAltroProtocollo(t *testing.T) {
	estraneo := avviaTCP(t, func(c net.Conn) { io.WriteString(c, "SSH-2.0-OpenSSH_9.6\r\n") })
	web := avviaHTTP(t, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "<html>ciao</html>") })
	out := esegui(t, map[string]any{"host": "127.0.0.1", "timeout_ms": 2000,
		"services": []string{"redis", "memcached", "mongodb", "elasticsearch", "docker"},
		"ports":    map[string]any{"redis": portaChiusa(t), "memcached": estraneo, "mongodb": estraneo, "elasticsearch": web, "docker": web},
	}, nil)
	if fs := perChiave(t, out); len(fs) != 0 {
		t.Fatalf("finding inattesi: %v", fs)
	}
	stati := map[string]string{}
	for _, s := range out.Data["result"].(map[string]any)["services"].([]any) {
		m := s.(map[string]any)
		stati[m["service"].(string)] = m["status"].(string)
	}
	if stati["redis"] != statoChiuso || stati["memcached"] != statoAltro || stati["mongodb"] != statoAltro || stati["elasticsearch"] != statoAltro {
		t.Errorf("stati = %v", stati)
	}
}

// Nessuna risposta certa: niente uscita findings.
func TestHostNonRaggiungibile(t *testing.T) {
	t.Setenv(netguard.EnvBloccaPrivati, "1")
	out := esegui(t, map[string]any{"host": "127.0.0.1", "services": []string{"redis", "docker"}}, nil)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("con nessuna risposta l'uscita findings non deve esserci")
	}
	res := out.Data["result"].(map[string]any)
	if res["reachable"] != false || res["error"] == nil {
		t.Fatalf("result = %v", res)
	}
}

func TestValutaTuttoFiltrato(t *testing.T) {
	_, fs, ragg := Valuta("h", []Esito{{Servizio: "redis", Porta: 1, Stato: statoFiltrato}, {Servizio: "etcd", Porta: 2, Stato: statoErrore}})
	if ragg || len(fs) != 0 {
		t.Fatalf("raggiungibile=%v finding=%v", ragg, fs)
	}
	_, _, ragg = Valuta("h", []Esito{{Servizio: "redis", Porta: 1, Stato: statoFiltrato}, {Servizio: "etcd", Porta: 2, Stato: statoChiuso}})
	if !ragg {
		t.Fatal("una porta rifiutata vuol dire host raggiungibile")
	}
}

func TestTimeoutSonda(t *testing.T) {
	// Un server che accetta e non risponde mai: la sonda finisce entro il
	// suo timeout, e la porta risulta aperta ma non riconosciuta.
	p := avviaTCP(t, func(c net.Conn) { io.Copy(io.Discard, c) })
	inizio := time.Now()
	out := esegui(t, map[string]any{"host": "127.0.0.1", "services": []string{"redis"}, "ports": map[string]any{"redis": p}, "timeout_ms": 300}, nil)
	if time.Since(inizio) > 3*time.Second {
		t.Fatalf("timeout non rispettato: %v", time.Since(inizio))
	}
	s := out.Data["result"].(map[string]any)["services"].([]any)[0].(map[string]any)
	if s["status"] != statoAltro {
		t.Fatalf("stato = %v", s)
	}
}

func TestRispostaRedisEnorme(t *testing.T) {
	p := avviaTCP(t, func(c net.Conn) {
		bufio.NewReader(c).ReadString('\n')
		io.WriteString(c, "+"+strings.Repeat("A", 100<<10))
	})
	out := esegui(t, map[string]any{"host": "127.0.0.1", "services": []string{"redis"}, "ports": map[string]any{"redis": p}}, nil)
	if fs := perChiave(t, out); len(fs) != 0 {
		t.Fatalf("finding = %v", fs)
	}
}

func TestHostDalDato(t *testing.T) {
	p := avviaHTTP(t, dockerFinto)
	fs := perChiave(t, esegui(t, map[string]any{"host_path": "ip", "services": []string{"docker"}, "ports": map[string]any{"docker": p}},
		map[string]any{"host": map[string]any{"ip": "127.0.0.1"}}))
	if fs["docker/"+strconv.Itoa(p)] == nil {
		t.Fatalf("finding = %v", fs)
	}
}
