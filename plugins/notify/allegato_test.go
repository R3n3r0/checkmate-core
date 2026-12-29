package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"strings"
	"testing"
)

var pdfFinto = []byte("%PDF-1.4\n% finto\n1 0 obj << >> endobj\n%%EOF\n")

func allegatoDi(corpo []byte, nome, tipo string) map[string]any {
	return map[string]any{"base64": base64.StdEncoding.EncodeToString(corpo), "filename": nome, "content_type": tipo, "size": len(corpo)}
}

// TestNotifyEmailConAllegato: il messaggio diventa multipart/mixed, con il
// testo e il PDF intatto sotto un nome ripulito.
func TestNotifyEmailConAllegato(t *testing.T) {
	srv, fine := smtpFinto(t)
	defer srv.Close()
	host, porta, _ := net.SplitHostPort(srv.Addr().String())
	cfg := fmt.Sprintf(`{"channel":"email","smtp_host":%q,"smtp_port":%s,"tls":"none","allow_insecure":true,
		"from":"scanner@esempio.it","to":["ops@esempio.it"]}`, host, porta)

	alert := map[string]any{"title": "Report settimanale: 2 finding aperti", "severity": "high", "summary": "**2 finding aperti**\n- Alta: 2"}
	out, err := esegui(t, cfg, map[string]any{"alert": alert, PortaAllegato: allegatoDi(pdfFinto, `..\..\report finale.PDF`, "application/pdf")})
	if err != nil {
		t.Fatal(err)
	}
	var render struct{ Text string }
	json.Unmarshal(out.Render, &render)
	if !strings.Contains(render.Text, "con allegato report_finale.pdf") {
		t.Fatalf("esito: %q", render.Text)
	}

	d := <-fine
	msg, err := mail.ReadMessage(strings.NewReader(d.corpo))
	if err != nil {
		t.Fatal(err)
	}
	tipo, param, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || tipo != "multipart/mixed" {
		t.Fatalf("content-type: %q %v", msg.Header.Get("Content-Type"), err)
	}
	mr := multipart.NewReader(msg.Body, param["boundary"])
	testo, err := mr.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(testo)
	if !strings.HasPrefix(testo.Header.Get("Content-Type"), "text/plain") || !strings.Contains(string(b), "- Alta: 2") {
		t.Fatalf("parte di testo: %q %q", testo.Header, b)
	}
	file, err := mr.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	if file.FileName() != "report_finale.pdf" || !strings.HasPrefix(file.Header.Get("Content-Type"), "application/pdf") {
		t.Fatalf("allegato: %q %q", file.FileName(), file.Header)
	}
	enc, _ := io.ReadAll(file)
	dec, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(string(enc), "\r\n", ""))
	if err != nil || !bytes.Equal(dec, pdfFinto) {
		t.Fatalf("contenuto dell'allegato: %v %q", err, dec)
	}
	if _, err := mr.NextPart(); err != io.EOF {
		t.Fatalf("parti in più: %v", err)
	}
}

func TestLeggiAllegatoRifiuta(t *testing.T) {
	grande := make([]byte, MaxAllegato+1)
	copy(grande, "%PDF-")
	for nome, v := range map[string]any{
		"non oggetto":    "ciao",
		"tipo vietato":   allegatoDi([]byte("MZ"), "a.exe", "application/x-msdownload"),
		"tipo mancante":  allegatoDi(pdfFinto, "a.pdf", ""),
		"svg":            allegatoDi([]byte("<svg/>"), "a.svg", "image/svg+xml"),
		"base64 rotto":   map[string]any{"base64": "@@@", "filename": "a.pdf", "content_type": "application/pdf"},
		"vuoto":          map[string]any{"base64": "", "filename": "a.pdf", "content_type": "application/pdf"},
		"non è un pdf":   allegatoDi([]byte("<html>"), "a.pdf", "application/pdf"),
		"oltre il tetto": allegatoDi(grande, "a.pdf", "application/pdf"),
		"non è uno zip":  allegatoDi([]byte("MZ"), "a.zip", "application/zip"),
	} {
		if _, err := leggiAllegato(v); err == nil {
			t.Errorf("%s: accettato", nome)
		}
	}
	a, err := leggiAllegato(allegatoDi([]byte("id,severity\n"), "", "text/csv; charset=utf-8"))
	if err != nil || a.Tipo != "text/csv" || a.Nome != "allegato.csv" {
		t.Fatalf("csv: %+v %v", a, err)
	}
	// La SBOM di sbom-generate: JSON valido, con l'estensione doppia.
	a, err = leggiAllegato(allegatoDi([]byte(`{"bomFormat":"CycloneDX"}`), "sbom-shop_web-5.1.cdx.json", "application/json"))
	if err != nil || a.Tipo != "application/json" || a.Nome != "sbom-shop_web-5.1.cdx.json" {
		t.Fatalf("json: %+v %v", a, err)
	}
	if _, err := leggiAllegato(allegatoDi([]byte("non json"), "x.json", "application/json")); err == nil {
		t.Fatal("json non valido accettato")
	}
	// Il pacchetto di evidence-pack.
	a, err = leggiAllegato(allegatoDi([]byte("PK\x03\x04resto"), "evidence-pack-nis2-2026-11-30.zip", "application/zip"))
	if err != nil || a.Tipo != "application/zip" || a.Nome != "evidence-pack-nis2-2026-11-30.zip" {
		t.Fatalf("zip: %+v %v", a, err)
	}
}

func TestNomeAllegato(t *testing.T) {
	for in, atteso := range map[string]string{
		"findings-report-2026-11-30.pdf":  "findings-report-2026-11-30.pdf",
		"../../etc/passwd":                "passwd.pdf",
		".nascosto.pdf":                   "nascosto.pdf",
		"a\"b\r\nX-Header: 1.pdf":         "a_b__X-Header__1.pdf",
		"report.html":                     "report.html.pdf",
		"àèì.pdf":                         "allegato.pdf",
		"...":                             "allegato.pdf",
		strings.Repeat("x", 300) + ".pdf": strings.Repeat("x", 96) + ".pdf",
	} {
		if got := nomeAllegato(in, ".pdf"); got != atteso {
			t.Errorf("nomeAllegato(%q) = %q, atteso %q", in, got, atteso)
		}
	}
}

// TestAllegatoFuoriDallEmail: Slack riceve il testo, l'allegato si ignora e
// l'esito lo dice; un allegato da solo non è un messaggio.
func TestAllegatoFuoriDallEmail(t *testing.T) {
	var corpo []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		corpo, _ = io.ReadAll(r.Body)
	}))
	defer srv.Close()
	all := allegatoDi(pdfFinto, "r.pdf", "application/pdf")
	out, err := esegui(t, fmt.Sprintf(`{"channel":"slack","url":%q}`, srv.URL), map[string]any{"alert": "riepilogo", PortaAllegato: all})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(corpo), "base64") || strings.Contains(string(corpo), "PDF") {
		t.Fatalf("l'allegato è finito su Slack: %s", corpo)
	}
	if !strings.Contains(string(out.Render), "allegato ignorato") {
		t.Fatalf("esito: %s", out.Render)
	}
	if _, err := esegui(t, `{"channel":"email","smtp_host":"h","from":"a@b.c","to":["d@e.f"]}`, map[string]any{PortaAllegato: all}); err == nil ||
		!strings.Contains(err.Error(), "nessun dato") {
		t.Fatalf("solo allegato: %v", err)
	}
	// Con l'email un allegato non valido ferma l'invio prima di connettersi.
	if _, err := esegui(t, `{"channel":"email","smtp_host":"h","from":"a@b.c","to":["d@e.f"]}`,
		map[string]any{"alert": "x", PortaAllegato: allegatoDi([]byte("x"), "a.exe", "application/octet-stream")}); err == nil ||
		!strings.Contains(err.Error(), "non ammesso") {
		t.Fatalf("allegato non valido: %v", err)
	}
}
