package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/findingkit"
	"go-va-continous-scanner/plugins/netguard"
	"go-va-continous-scanner/plugins/xform"
)

// --- bersagli ---

// bersaglio e' un indirizzo da interrogare con l'asset con cui si
// presenta: l'IP stesso, o l'hostname indicato dall'utente.
type bersaglio struct {
	ip    netip.Addr
	asset string
}

// voci raccoglie le stringhe dei bersagli dalla config o dalla porta host.
func voci(o opzioni, dati map[string]any) ([]string, error) {
	if len(o.targetConfig) > 0 {
		return o.targetConfig, nil
	}
	v, ok := xform.SoloValore(dati, "host")
	if !ok {
		return nil, fmt.Errorf("bersagli mancanti: indica targets o collega un nodo a monte")
	}
	var out []string
	var visita func(v any, prof int) error
	visita = func(v any, prof int) error {
		if len(out) > maxHost {
			return fmt.Errorf("oltre %d bersagli in ingresso", maxHost)
		}
		if o.hostPath != "" && prof == 0 {
			if _, lista := v.([]any); !lista {
				got, trovato := xform.Lookup(v, o.hostPath)
				if !trovato {
					return fmt.Errorf("il campo %q non esiste nel dato in ingresso", o.hostPath)
				}
				v = got
			}
		}
		switch x := v.(type) {
		case string:
			out = append(out, x)
		case []string:
			out = append(out, x...)
		case []any:
			if prof > 1 {
				return fmt.Errorf("lista di bersagli annidata troppo a fondo")
			}
			for _, e := range x {
				if o.hostPath != "" {
					got, trovato := xform.Lookup(e, o.hostPath)
					if !trovato {
						continue
					}
					e = got
				}
				if err := visita(e, prof+1); err != nil {
					return err
				}
			}
		case map[string]any:
			for _, k := range []string{"ip", "host", "address"} {
				if s, ok := x[k].(string); ok && strings.TrimSpace(s) != "" {
					out = append(out, s)
					return nil
				}
			}
			return fmt.Errorf("un bersaglio in ingresso e' un oggetto senza campo ip, host o address: indica host_path")
		default:
			return fmt.Errorf("bersaglio in ingresso di tipo %T non gestito: indica host_path", v)
		}
		return nil
	}
	if err := visita(v, 0); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("nessun bersaglio nel dato in ingresso")
	}
	return out, nil
}

// risolviBersagli espande reti e hostname in indirizzi IPv4, toglie i
// doppioni e quelli che netguard non ammette. avvisi riceve cio' che si e'
// scartato.
func risolviBersagli(ctx context.Context, elenco []string, risolvi func(context.Context, string) (netip.Addr, error)) ([]bersaglio, []string, error) {
	var out []bersaglio
	var avvisi []string
	visti := map[netip.Addr]bool{}
	aggiungi := func(ip netip.Addr, asset string) error {
		if visti[ip] {
			return nil
		}
		if err := netguard.Verifica(ip); err != nil {
			avvisi = append(avvisi, fmt.Sprintf("%s scartato: %v", ip, err))
			return nil
		}
		if len(out) >= maxHost {
			return fmt.Errorf("oltre %d indirizzi: restringi i bersagli", maxHost)
		}
		visti[ip] = true
		out = append(out, bersaglio{ip, asset})
		return nil
	}
	for _, v := range elenco {
		s := strings.TrimSpace(v)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil || !p.Addr().Is4() {
				return nil, nil, fmt.Errorf("rete %q non valida: ammesse solo reti IPv4", findingkit.Tronca(s, 60))
			}
			if p.Bits() < prefissoMinimo {
				return nil, nil, fmt.Errorf("rete %s troppo ampia: al massimo /%d", p, prefissoMinimo)
			}
			p = p.Masked()
			ultimo := ultimoIndirizzo(p)
			for ip := p.Addr(); p.Contains(ip); ip = ip.Next() {
				// Indirizzo di rete e broadcast di una rete fino a /30.
				if p.Bits() <= 30 && (ip == p.Addr() || ip == ultimo) {
					continue
				}
				if err := aggiungi(ip, ip.String()); err != nil {
					return nil, nil, err
				}
			}
			continue
		}
		if ip, err := netip.ParseAddr(s); err == nil {
			ip = ip.Unmap()
			if !ip.Is4() {
				return nil, nil, fmt.Errorf("%s: per ora sono ammessi solo indirizzi IPv4", s)
			}
			if err := aggiungi(ip, ip.String()); err != nil {
				return nil, nil, err
			}
			continue
		}
		if len(s) > 253 || !hostValido.MatchString(s) {
			return nil, nil, fmt.Errorf("bersaglio non valido: %q — ammessi IP, reti IPv4 e hostname", findingkit.Tronca(s, 80))
		}
		ip, err := risolvi(ctx, s)
		if err != nil {
			avvisi = append(avvisi, fmt.Sprintf("%s non risolto: %v", s, err))
			continue
		}
		if err := aggiungi(ip, strings.ToLower(strings.TrimSuffix(s, "."))); err != nil {
			return nil, nil, err
		}
	}
	if len(out) == 0 {
		return nil, avvisi, fmt.Errorf("nessun indirizzo da interrogare: %s", strings.Join(avvisi, "; "))
	}
	return out, avvisi, nil
}

func ultimoIndirizzo(p netip.Prefix) netip.Addr {
	b := p.Addr().As4()
	host := uint32(1)<<(32-p.Bits()) - 1
	v := (uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])) | host
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// risolviNome risolve un hostname nel primo indirizzo IPv4.
func risolviNome(ctx context.Context, nome string) (netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", nome)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("risoluzione fallita")
	}
	for _, ip := range ips {
		if ip = ip.Unmap(); ip.Is4() {
			return ip, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("nessun indirizzo IPv4")
}
