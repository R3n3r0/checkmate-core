package main

import (
	"strings"

	"go-va-continous-scanner/plugins/findingkit"
	"go-va-continous-scanner/plugins/xform"
)

// Voce e' un host da valutare: l'asset con cui lo conoscono gli altri
// plugin, e tutti i nomi e gli IP con cui un dispositivo potrebbe
// riportarlo.
type Voce struct {
	Host   string
	Nomi   []string
	IP     []string
	Fonti  []string
	OS     string
	chiavi map[string]bool
}

func voceDa(x any, percorso, fonte string) *Voce {
	v := &Voce{Fonti: []string{fonte}, chiavi: map[string]bool{}}
	identificativo := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		if ip := ipValido(s); ip != "" {
			if !contiene(v.IP, ip) {
				v.IP = append(v.IP, ip)
				v.chiavi["ip:"+ip] = true
			}
			return
		}
		if n := nomeHost(s); n != "" && !contiene(v.Nomi, n) {
			v.Nomi = append(v.Nomi, n)
			if strings.Contains(n, ".") {
				v.chiavi["fqdn:"+n] = true
			}
		}
	}
	switch t := x.(type) {
	case string:
		v.Host = strings.TrimSpace(t)
		identificativo(t)
	case map[string]any:
		if percorso != "" {
			if h, ok := xform.Lookup(t, percorso); ok {
				v.Host = strings.TrimSpace(findingkit.Testo(h))
			}
		}
		if v.Host == "" {
			v.Host = strings.TrimSpace(findingkit.Testo(t["host"]))
		}
		identificativo(v.Host)
		for _, c := range campiNome {
			identificativo(findingkit.Testo(t[c]))
		}
		for _, c := range campiIP {
			identificativo(findingkit.Testo(t[c]))
		}
		if v.Host == "" {
			switch {
			case len(v.Nomi) > 0:
				v.Host = v.Nomi[0]
			case len(v.IP) > 0:
				v.Host = v.IP[0]
			}
		}
	default:
		return nil
	}
	if len(v.Nomi) == 0 && len(v.IP) == 0 {
		return nil
	}
	v.Host = pulisci(v.Host, 253)
	return v
}

func (v *Voce) unisci(w *Voce) {
	for _, n := range w.Nomi {
		if !contiene(v.Nomi, n) {
			v.Nomi = append(v.Nomi, n)
		}
	}
	for _, ip := range w.IP {
		if !contiene(v.IP, ip) {
			v.IP = append(v.IP, ip)
		}
	}
	for _, f := range w.Fonti {
		if !contiene(v.Fonti, f) {
			v.Fonti = append(v.Fonti, f)
		}
	}
	if v.OS == "" {
		v.OS = w.OS
	}
	for k := range w.chiavi {
		v.chiavi[k] = true
	}
}

func escluso(v *Voce, pattern []string) bool {
	if len(pattern) == 0 {
		return false
	}
	for _, s := range append(append([]string{strings.ToLower(v.Host)}, v.Nomi...), v.IP...) {
		if findingkit.GlobUno(pattern, s) {
			return true
		}
	}
	return false
}
