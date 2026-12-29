package main

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// hostValido ammette solo cio' che e' davvero un bersaglio: lettere, cifre,
// punti, trattini, due punti (IPv6) e la barra del CIDR. Serve a impedire che un
// valore come "-oN /etc/passwd" arrivato da una riga di CSV venga letto da nmap
// come un'opzione invece che come un host.
var hostValido = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]*(/[0-9]{1,3})?$`)

// ipOCIDR dice se s è un indirizzo IP o un prefisso CIDR.
func ipOCIDR(s string) bool {
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	_, err := netip.ParsePrefix(s)
	return err == nil
}

// ipv6 dice se il bersaglio è un indirizzo o un CIDR IPv6.
func ipv6(s string) bool {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Is6() && !a.Is4In6()
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Addr().Is6() && !p.Addr().Is4In6()
	}
	return false
}

// porteValide ammette la sintassi delle porte di nmap e nient'altro.
var porteValide = regexp.MustCompile(`^[0-9TU,:-]+$`)

// Argomenti costruisce la riga di comando. Tutto cio' che vi finisce e' o una
// costante o un valore validato: nessun testo libero dalla configurazione.
func Argomenti(cfg config, host string) ([]string, error) {
	// Un IPv6 può iniziare con ":" ("::1"), che la regex rifiuta per non
	// confondere un host con un'opzione: se è un indirizzo o un CIDR valido
	// non può essere letto da nmap come opzione.
	if !hostValido.MatchString(host) && !ipOCIDR(host) {
		return nil, fmt.Errorf("bersaglio non valido: %q — ammessi hostname, IP e CIDR", host)
	}
	if err := verificaAmpiezza(host); err != nil {
		return nil, err
	}

	// -sT (connect scan) e non -sS: il SYN scan richiede socket raw, che dentro
	// il rootfs isolato del plugin non ci sono. Meglio uno scan che funziona di
	// uno che fallisce a ogni esecuzione.
	args := []string{"-sT", "-oX", "-"}

	ritmo := cfg.Ritmo
	if ritmo == 0 {
		ritmo = 4
	}
	if ritmo < 0 || ritmo > 5 {
		return nil, fmt.Errorf("ritmo %d fuori scala (0-5)", cfg.Ritmo)
	}
	args = append(args, fmt.Sprintf("-T%d", ritmo))

	if cfg.SenzaPing {
		args = append(args, "-Pn")
	}
	switch {
	case cfg.TutteLePorte:
		args = append(args, "-p-")
	case strings.TrimSpace(cfg.Porte) != "":
		p := strings.ReplaceAll(strings.TrimSpace(cfg.Porte), " ", "")
		if !porteValide.MatchString(p) {
			return nil, fmt.Errorf("specifica delle porte non valida: %q", cfg.Porte)
		}
		args = append(args, "-p", p)
	}
	if cfg.Versioni {
		args = append(args, "-sV")
		if n := cfg.IntensitaVersioni; n != nil {
			if *n < 0 || *n > 9 {
				return nil, fmt.Errorf("intensita' %d fuori scala (0-9)", *n)
			}
			args = append(args, "--version-intensity", strconv.Itoa(*n))
		}
	}
	if cfg.SistemaOperativo {
		args = append(args, "-O")
	}
	// Il separatore "--" chiude le opzioni: da qui in poi nmap tratta tutto come
	// bersaglio, anche se la validazione dovesse un giorno lasciar passare
	// qualcosa che sembra un flag.
	// nmap scansiona IPv6 solo con -6.
	if ipv6(host) {
		args = append(args, "-6")
	}
	args = append(args, "--", host)
	return args, nil
}

// ottetto e' un elemento di un range IPv4 alla nmap: 10, 0-255, 1-, -100, -.
var ottetto = regexp.MustCompile(`^[0-9]*-?[0-9]*$`)

// verificaAmpiezza conta quanti indirizzi copre il bersaglio — CIDR, range di
// ottetti o entrambi — e rifiuta oltre maxIndirizzi. Un hostname con prefisso
// (esempio.it/24) e' per nmap un CIDR IPv4 attorno all'indirizzo risolto.
func verificaAmpiezza(host string) error {
	base, prefisso, haPrefisso := strings.Cut(host, "/")
	totale := 1
	if haPrefisso {
		n, err := strconv.Atoi(prefisso)
		if err != nil {
			return fmt.Errorf("prefisso CIDR non valido: %q", host)
		}
		bit := 32
		if ip, err := netip.ParseAddr(base); err == nil && ip.Is6() && !ip.Is4In6() {
			bit = 128
		}
		if n < 0 || n > bit {
			return fmt.Errorf("prefisso /%d fuori scala per %q", n, base)
		}
		if bit-n > 16 {
			return fmt.Errorf("bersaglio %q troppo ampio: al massimo %d indirizzi (/16 IPv4, /112 IPv6)", host, maxIndirizzi)
		}
		totale = 1 << (bit - n)
	}

	if parti := strings.Split(base, "."); len(parti) == 4 {
		for _, p := range parti {
			if !ottetto.MatchString(p) {
				// Non e' un range di ottetti: un hostname che contiene trattini.
				return nil
			}
		}
		for _, p := range parti {
			da, a, isRange := strings.Cut(p, "-")
			if !isRange {
				continue
			}
			inizio, fine := 0, 255
			if da != "" {
				inizio, _ = strconv.Atoi(da)
			}
			if a != "" {
				fine, _ = strconv.Atoi(a)
			}
			if fine >= inizio {
				totale *= fine - inizio + 1
			}
			if totale > maxIndirizzi {
				return fmt.Errorf("bersaglio %q troppo ampio: al massimo %d indirizzi (/16 IPv4, /112 IPv6)", host, maxIndirizzi)
			}
		}
	}
	return nil
}
