package main

import (
	"bufio"
	"net"
	"strconv"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func TestSTARTTLSSMTP(t *testing.T) {
	p := nuovaPKI(t, "")
	porta := serverTLS(t, cfgDebole(p), smtp)
	ps := strconv.Itoa(porta)
	out := esegui(t, `{"host":"127.0.0.1","ports":[`+ps+`],"starttls":{"`+ps+`":"smtp"},"versions":["tls1.0","tls1.2"],"revocation":false}`)
	fs := findingsDi(t, out)
	if f := fs["tls-protocol smtp/"+ps+"/tls1.0"]; f == nil || f["severity"] != "medium" {
		t.Errorf("tls-protocol STARTTLS: %v (ho %v)", f, chiavi(fs))
	}
	if _, ok := fs["tls-cipher "+ps+"/tls1.0/TLS_RSA_WITH_3DES_EDE_CBC_SHA"]; !ok {
		t.Error("suite debole via STARTTLS mancante")
	}
	ei := out.Data["result"].(map[string]any)["ports"].([]*esitoPorta)[0].Indirizzi[0]
	if ei.JARM != "" {
		t.Error("JARM calcolato su STARTTLS")
	}
}

func TestSTARTTLSNonOfferto(t *testing.T) {
	p := nuovaPKI(t, "")
	porta := serverTLS(t, cfgDebole(p), func(c net.Conn) bool {
		br := bufio.NewReader(c)
		c.Write([]byte("220 prova\r\n"))
		br.ReadString('\n')
		c.Write([]byte("250 prova\r\n"))
		return false
	})
	ps := strconv.Itoa(porta)
	out := esegui(t, `{"host":"127.0.0.1","ports":[`+ps+`],"starttls":{"`+ps+`":"smtp"}}`)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Error("findings emessi senza STARTTLS")
	}
	if !strings.Contains(out.Data["result"].(map[string]any)["incomplete"].(string), "STARTTLS") {
		t.Error("motivo STARTTLS assente")
	}
}
