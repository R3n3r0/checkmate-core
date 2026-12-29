package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"go-va-continous-scanner/plugins/findingkit"
)

// voceKnownHosts e' una riga di known_hosts: i pattern degli host e la
// chiave. revocata viene da @revoked.
type voceKnownHosts struct {
	host     []string
	chiave   ssh.PublicKey
	revocata bool
}

// parseKnownHosts legge il contenuto di un file known_hosts. Le righe
// @cert-authority sono rifiutate: il plugin verifica chiavi, non certificati.
func parseKnownHosts(testo string) ([]voceKnownHosts, error) {
	var out []voceKnownHosts
	resto := []byte(testo)
	for n := 1; len(bytes.TrimSpace(resto)) > 0; n++ {
		marker, host, chiave, _, dopo, err := ssh.ParseKnownHosts(resto)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("known_hosts non valido: %v", err)
		}
		resto = dopo
		switch marker {
		case "":
		case "revoked":
		default:
			return nil, fmt.Errorf("known_hosts: righe @%s non supportate (servono le chiavi degli host)", findingkit.Tronca(marker, 20))
		}
		out = append(out, voceKnownHosts{host: host, chiave: chiave, revocata: marker == "revoked"})
		if len(out) > 10000 {
			return nil, fmt.Errorf("known_hosts: troppe righe")
		}
	}
	return out, nil
}

// chiaviAttese sono le chiavi accettate per l'host di questa esecuzione.
type chiaviAttese struct {
	voci     []voceKnownHosts
	impronte []string
}

// nomiHost sono le forme con cui l'host compare in known_hosts: "host" sulla
// 22, "[host]:porta" altrimenti.
func nomiHost(host string, porta int) []string {
	if porta == portaDefault {
		return []string{strings.ToLower(host)}
	}
	return []string{"[" + strings.ToLower(host) + "]:" + strconv.Itoa(porta)}
}

// corrisponde applica i pattern di una riga (anche hashed |1|sale|hash, con
// * e ? e la negazione !) ai nomi dell'host.
func corrisponde(pattern []string, nomi []string) bool {
	trovato := false
	for _, p := range pattern {
		negato := strings.HasPrefix(p, "!")
		p = strings.TrimPrefix(p, "!")
		for _, n := range nomi {
			ok := false
			if strings.HasPrefix(p, "|1|") {
				ok = hashCorrisponde(p, n)
			} else {
				ok = findingkit.Glob(p, n)
			}
			if ok && negato {
				return false
			}
			if ok {
				trovato = true
			}
		}
	}
	return trovato
}

func hashCorrisponde(voce, nome string) bool {
	parti := strings.Split(voce, "|")
	if len(parti) != 4 {
		return false
	}
	sale, err1 := base64.StdEncoding.DecodeString(parti[2])
	atteso, err2 := base64.StdEncoding.DecodeString(parti[3])
	if err1 != nil || err2 != nil {
		return false
	}
	m := hmac.New(sha1.New, sale)
	m.Write([]byte(nome))
	return hmac.Equal(m.Sum(nil), atteso)
}

// perHost ritorna le chiavi di known_hosts che valgono per l'host e quelle
// revocate.
func (a *chiaviAttese) perHost(host string, porta int) (valide, revocate []ssh.PublicKey) {
	nomi := nomiHost(host, porta)
	for _, v := range a.voci {
		if !corrisponde(v.host, nomi) {
			continue
		}
		if v.revocata {
			revocate = append(revocate, v.chiave)
		} else {
			valide = append(valide, v.chiave)
		}
	}
	return valide, revocate
}

// algoritmi restringe la negoziazione ai tipi di chiave noti per l'host:
// senza, il server potrebbe presentare una chiave ed25519 mentre known_hosts
// ha la sola RSA, e la verifica fallirebbe per un falso allarme. Con le sole
// impronte il tipo non e' noto e si lascia la scelta al server.
func (a *chiaviAttese) algoritmi(host string, porta int) []string {
	if len(a.impronte) > 0 {
		return nil
	}
	valide, _ := a.perHost(host, porta)
	visti := map[string]bool{}
	var out []string
	aggiungi := func(s string) {
		if !visti[s] {
			visti[s] = true
			out = append(out, s)
		}
	}
	for _, k := range valide {
		if k.Type() == ssh.KeyAlgoRSA {
			aggiungi(ssh.KeyAlgoRSASHA512)
			aggiungi(ssh.KeyAlgoRSASHA256)
		}
		aggiungi(k.Type())
	}
	return out
}

// verifica e' la HostKeyCallback: la chiave presentata deve essere fra
// quelle di known_hosts per l'host, o avere una delle impronte indicate.
// L'errore riporta l'impronta vista (un dato pubblico), cosi' l'operatore
// puo' confrontarla con quella vera prima di aggiungerla.
func (a *chiaviAttese) verifica(host string, porta int) ssh.HostKeyCallback {
	return func(_ string, _ net.Addr, k ssh.PublicKey) error {
		valide, revocate := a.perHost(host, porta)
		vista := k.Marshal()
		for _, r := range revocate {
			if bytes.Equal(r.Marshal(), vista) {
				return fmt.Errorf("%w: la chiave %s %s e' revocata in known_hosts", errChiaveHost, k.Type(), ssh.FingerprintSHA256(k))
			}
		}
		for _, v := range valide {
			if bytes.Equal(v.Marshal(), vista) {
				return nil
			}
		}
		imp := ssh.FingerprintSHA256(k)
		for _, f := range a.impronte {
			if f == imp {
				return nil
			}
		}
		if len(valide) == 0 && len(a.impronte) == 0 {
			return fmt.Errorf("%w: nessuna chiave attesa per %s in known_hosts (il server presenta %s %s): aggiungila dopo averla verificata", errChiaveHost, host, k.Type(), imp)
		}
		return fmt.Errorf("%w: il server presenta %s %s, diversa da quelle attese (possibile man-in-the-middle o chiave cambiata)", errChiaveHost, k.Type(), imp)
	}
}
