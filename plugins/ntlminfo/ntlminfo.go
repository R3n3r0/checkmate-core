// Package ntlminfo e' la libreria comune dei plugin che leggono le
// informazioni che un server Windows (o Samba) rivela nel messaggio NTLMSSP
// CHALLENGE, prima di qualsiasi autenticazione: nome NetBIOS e DNS della
// macchina, dominio, foresta e versione del sistema operativo (smb-audit via
// SMB2 SESSION_SETUP, remote-access-audit via CredSSP di RDP, in futuro
// ad-ldap-audit e winrm-inventory). Non e' un plugin.
//
// # Cosa fa
//
//   - costruisce il messaggio NEGOTIATE (MS-NLMP 2.2.1.1), anche avvolto in
//     SPNEGO (RFC 4178) come lo vuole SMB2;
//   - interpreta il CHALLENGE (MS-NLMP 2.2.1.2) trovato in un buffer
//     qualunque (SPNEGO, TSRequest di CredSSP): AV pair e versione;
//   - costruisce l'AUTHENTICATE anonimo (MS-NLMP 3.2.5.1.2), che serve solo
//     alla sessione nulla di smb-audit, opt-in;
//   - traduce la versione (major.minor.build) nelle release di Windows di
//     endoflife.date, per os-eol.
//
// # Cosa NON fa
//
// Non calcola risposte NTLM e non manda mai credenziali: l'unico
// AUTHENTICATE che sa costruire e' quello anonimo, con utente, dominio e
// risposte vuote. La versione nel CHALLENGE non riporta l'UBR (il livello di
// patch): si conosce la release, non gli aggiornamenti installati.
//
// I messaggi arrivano dal bersaglio di una scansione: ogni campo e' letto con
// limiti espliciti e ripulito dai caratteri di controllo.
package ntlminfo

import (
	"errors"
	"fmt"
	"time"
)

// Firma e' l'inizio di ogni messaggio NTLMSSP.
var Firma = []byte("NTLMSSP\x00")

// Flag di negoziazione (MS-NLMP 2.2.2.5) usati dal plugin.
const (
	FlagUnicode         = 0x00000001
	FlagOEM             = 0x00000002
	FlagRichiestaTarget = 0x00000004
	FlagFirma           = 0x00000010
	FlagSigillo         = 0x00000020
	FlagNTLM            = 0x00000200
	FlagAnonimo         = 0x00000800
	FlagFirmaSempre     = 0x00008000
	FlagSessioneEstesa  = 0x00080000
	FlagTargetInfo      = 0x00800000
	FlagVersione        = 0x02000000
	Flag128             = 0x20000000
	FlagScambioChiave   = 0x40000000
	Flag56              = 0x80000000

	// flagNegotiate sono quelli di un client Windows moderno: chiederne
	// meno fa rispondere alcuni server senza TargetInfo o senza versione.
	flagNegotiate = FlagUnicode | FlagOEM | FlagRichiestaTarget | FlagFirma | FlagSigillo |
		FlagNTLM | FlagFirmaSempre | FlagSessioneEstesa | FlagTargetInfo | FlagVersione |
		Flag128 | FlagScambioChiave | Flag56
)

// Tipi di AV pair (MS-NLMP 2.2.2.1).
const (
	avFine           = 0
	avNomeNetBIOS    = 1
	avDominioNetBIOS = 2
	avNomeDNS        = 3
	avDominioDNS     = 4
	avAlberoDNS      = 5
	avFlag           = 6
	avTimestamp      = 7
)

const (
	// maxMessaggio e' il tetto a un CHALLENGE: quelli veri stanno sotto i
	// 1000 byte.
	maxMessaggio = 16 << 10
	maxAV        = 64
	maxCampo     = 255
)

// ErrAssente: nel buffer non c'e' un CHALLENGE NTLMSSP.
var ErrAssente = errors.New("nessun messaggio NTLMSSP CHALLENGE nella risposta")

// Versione e' il campo VERSION del CHALLENGE (MS-NLMP 2.2.2.10).
type Versione struct {
	Major     uint8
	Minor     uint8
	Build     uint16
	Revisione uint8
}

// String e' la forma "10.0.19045".
func (v Versione) String() string {
	return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Build)
}

// Info e' cio' che il server rivela nel CHALLENGE.
type Info struct {
	// TargetName e' il nome del dominio (o della macchina, se fuori
	// dominio) nel campo TargetName.
	TargetName     string
	NomeNetBIOS    string
	DominioNetBIOS string
	NomeDNS        string
	DominioDNS     string
	AlberoDNS      string
	// Versione e' nil se il server non la manda (flag VERSION assente).
	Versione *Versione
	// Ora e' il timestamp del server (MsvAvTimestamp), zero se assente.
	Ora   time.Time
	Flags uint32
}

// Mappa e' la forma per result ed evidence. L'ora del server resta fuori:
// cambia a ogni run, e in evidence renderebbe il finding "cambiato".
func (i *Info) Mappa() map[string]any {
	m := map[string]any{}
	for k, v := range map[string]string{
		"target_name": i.TargetName, "netbios_name": i.NomeNetBIOS, "netbios_domain": i.DominioNetBIOS,
		"dns_name": i.NomeDNS, "dns_domain": i.DominioDNS, "dns_tree": i.AlberoDNS,
	} {
		if v != "" {
			m[k] = v
		}
	}
	if i.Versione != nil {
		m["os_version"] = i.Versione.String()
		m["os_build"] = int(i.Versione.Build)
		m["ntlm_revision"] = int(i.Versione.Revisione)
	}
	return m
}
