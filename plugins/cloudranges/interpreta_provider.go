package cloudranges

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------------------
// Interpretazione per provider

func interpretaAWS(corpo []byte) ([]Intervallo, string, error) {
	var g struct {
		Token    string `json:"syncToken"`
		Data     string `json:"createDate"`
		Prefissi []struct {
			P       string `json:"ip_prefix"`
			Regione string `json:"region"`
			Serv    string `json:"service"`
		} `json:"prefixes"`
		Prefissi6 []struct {
			P       string `json:"ipv6_prefix"`
			Regione string `json:"region"`
			Serv    string `json:"service"`
		} `json:"ipv6_prefixes"`
	}
	if err := json.Unmarshal(corpo, &g); err != nil {
		return nil, "", errors.New("ip-ranges.json di AWS non interpretabile")
	}
	var iv []Intervallo
	for _, x := range g.Prefissi {
		if err := aggiungi(&iv, AWS, x.P, x.Serv, x.Regione); err != nil {
			return nil, "", err
		}
	}
	for _, x := range g.Prefissi6 {
		if err := aggiungi(&iv, AWS, x.P, x.Serv, x.Regione); err != nil {
			return nil, "", err
		}
	}
	return iv, g.Data, nil
}

func interpretaGCP(corpo []byte) ([]Intervallo, string, error) {
	var g struct {
		Data     string `json:"creationTime"`
		Prefissi []struct {
			P4    string `json:"ipv4Prefix"`
			P6    string `json:"ipv6Prefix"`
			Serv  string `json:"service"`
			Scope string `json:"scope"`
		} `json:"prefixes"`
	}
	if err := json.Unmarshal(corpo, &g); err != nil {
		return nil, "", errors.New("cloud.json di GCP non interpretabile")
	}
	var iv []Intervallo
	for _, x := range g.Prefissi {
		p := x.P4
		if p == "" {
			p = x.P6
		}
		if err := aggiungi(&iv, GCP, p, x.Serv, x.Scope); err != nil {
			return nil, "", err
		}
	}
	return iv, g.Data, nil
}

func interpretaAzure(corpo []byte) ([]Intervallo, string, error) {
	var g struct {
		Cambio int `json:"changeNumber"`
		Valori []struct {
			Nome string `json:"name"`
			Prop struct {
				Regione  string   `json:"region"`
				Servizio string   `json:"systemService"`
				Prefissi []string `json:"addressPrefixes"`
			} `json:"properties"`
		} `json:"values"`
	}
	if err := json.Unmarshal(corpo, &g); err != nil {
		return nil, "", errors.New("ServiceTags di Azure non interpretabile")
	}
	var iv []Intervallo
	for _, v := range g.Valori {
		servizio := v.Prop.Servizio
		if servizio == "" {
			// AzureCloud.westeurope: il servizio e' la parte prima del punto.
			servizio, _, _ = strings.Cut(v.Nome, ".")
		}
		for _, p := range v.Prop.Prefissi {
			if err := aggiungi(&iv, Azure, p, servizio, v.Prop.Regione); err != nil {
				return nil, "", err
			}
		}
	}
	versione := ""
	if g.Cambio > 0 {
		versione = strconv.Itoa(g.Cambio)
	}
	return iv, versione, nil
}

func interpretaTesto(p string, corpo []byte) ([]Intervallo, error) {
	var iv []Intervallo
	sc := bufio.NewScanner(bytes.NewReader(corpo))
	for sc.Scan() {
		riga := strings.TrimSpace(sc.Text())
		if riga == "" || strings.HasPrefix(riga, "#") {
			continue
		}
		if err := aggiungi(&iv, p, riga, "", ""); err != nil {
			return nil, err
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("elenco %s non interpretabile", p)
	}
	return iv, nil
}

func interpretaFastly(corpo []byte) ([]Intervallo, error) {
	var g struct {
		V4 []string `json:"addresses"`
		V6 []string `json:"ipv6_addresses"`
	}
	if err := json.Unmarshal(corpo, &g); err != nil {
		return nil, errors.New("public-ip-list di Fastly non interpretabile")
	}
	var iv []Intervallo
	for _, p := range append(g.V4, g.V6...) {
		if err := aggiungi(&iv, Fastly, p, "", ""); err != nil {
			return nil, err
		}
	}
	return iv, nil
}

func interpretaOracle(corpo []byte) ([]Intervallo, string, error) {
	var g struct {
		Data    string `json:"last_updated_timestamp"`
		Regioni []struct {
			Regione string `json:"region"`
			CIDR    []struct {
				CIDR string   `json:"cidr"`
				Tag  []string `json:"tags"`
			} `json:"cidrs"`
		} `json:"regions"`
	}
	if err := json.Unmarshal(corpo, &g); err != nil {
		return nil, "", errors.New("public_ip_ranges.json di Oracle non interpretabile")
	}
	var iv []Intervallo
	for _, r := range g.Regioni {
		for _, c := range r.CIDR {
			if err := aggiungi(&iv, Oracle, c.CIDR, strings.Join(c.Tag, "/"), r.Regione); err != nil {
				return nil, "", err
			}
		}
	}
	return iv, g.Data, nil
}
