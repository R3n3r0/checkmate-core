package cloudranges

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

func TestInterpreta(t *testing.T) {
	if _, _, err := Interpreta(AWS, []byte(`{"prefixes":[{"ip_prefix":"10.0.0.0/4"}]}`)); err == nil {
		t.Error("un elenco con soli prefissi troppo larghi e' un errore")
	}
	if _, _, err := Interpreta(GCP, []byte(`<html>`)); err == nil {
		t.Error("atteso errore su un corpo non JSON")
	}
	if _, _, err := Interpreta("digitalocean", nil); err == nil {
		t.Error("provider sconosciuto")
	}
	iv, _, err := Interpreta(Oracle, []byte(`{"regions":[{"region":"<script>","cidrs":[{"cidr":"152.67.128.0/19","tags":["OCI"]}]}]}`))
	if err != nil || iv[0].Regione != "" {
		t.Errorf("campi con caratteri non ammessi vanno svuotati: %+v %v", iv, err)
	}
}

func TestOpzioni(t *testing.T) {
	for _, o := range []Opzioni{{Provider: []string{"digitalocean"}}, {TTL: time.Second}, {TTL: 8 * 24 * time.Hour}} {
		if _, _, err := o.Valida(); err == nil {
			t.Errorf("%+v: atteso errore", o)
		}
	}
	p, ttl, err := Opzioni{Provider: []string{"oracle", " AWS ", "aws"}}.Valida()
	if err != nil || len(p) != 2 || p[0] != AWS || p[1] != Oracle || ttl != TTLDefault {
		t.Fatalf("%v %v %v", p, ttl, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	nuovaFonte(t)
	if _, err := Carica(ctx, Opzioni{Provider: []string{AWS}}); err == nil {
		t.Fatal("contesto annullato: atteso errore")
	}
	var nilIdx *Indice
	if nilIdx.Cerca(netip.MustParseAddr("3.5.1.1")) != nil {
		t.Fatal("indice nil")
	}
}
