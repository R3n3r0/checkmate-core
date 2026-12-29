package ntlminfo

import (
	"encoding/binary"
)

// ---------------------------------------------------------------------------
// Messaggi del client

// Negotiate ritorna il messaggio NEGOTIATE, con la versione di un client
// Windows 10 (alcuni server la vogliono per rispondere con la loro).
func Negotiate() []byte {
	b := make([]byte, 0, 40)
	b = append(b, Firma...)
	b = binary.LittleEndian.AppendUint32(b, 1)
	b = binary.LittleEndian.AppendUint32(b, flagNegotiate)
	// DomainNameFields e WorkstationFields vuoti, offset alla fine.
	b = append(b, campo(0, 40)...)
	b = append(b, campo(0, 40)...)
	// Version: 10.0.19041, revisione NTLMSSP 15.
	b = append(b, 10, 0)
	b = binary.LittleEndian.AppendUint16(b, 19041)
	b = append(b, 0, 0, 0, 0x0f)
	return b
}

// AuthenticateAnonimo ritorna l'AUTHENTICATE di una sessione anonima:
// utente, dominio e postazione vuoti, risposta LM di un solo byte zero e
// risposta NT vuota (MS-NLMP 3.2.5.1.2). Non porta alcuna credenziale.
func AuthenticateAnonimo() []byte {
	const intest = 64
	flags := uint32(FlagUnicode | FlagRichiestaTarget | FlagNTLM | FlagAnonimo | FlagFirmaSempre |
		FlagSessioneEstesa | FlagTargetInfo | Flag128 | Flag56)
	b := make([]byte, 0, intest+1)
	b = append(b, Firma...)
	b = binary.LittleEndian.AppendUint32(b, 3)
	b = append(b, campo(1, intest)...)   // LmChallengeResponse: Z(1)
	b = append(b, campo(0, intest+1)...) // NtChallengeResponse
	b = append(b, campo(0, intest+1)...) // DomainName
	b = append(b, campo(0, intest+1)...) // UserName
	b = append(b, campo(0, intest+1)...) // Workstation
	b = append(b, campo(0, intest+1)...) // EncryptedRandomSessionKey
	b = binary.LittleEndian.AppendUint32(b, flags)
	return append(b, 0)
}

// campo e' un descrittore Len/MaxLen/Offset di un messaggio NTLM.
func campo(n uint16, off uint32) []byte {
	b := binary.LittleEndian.AppendUint16(nil, n)
	b = binary.LittleEndian.AppendUint16(b, n)
	return binary.LittleEndian.AppendUint32(b, off)
}

// oidSPNEGO e oidNTLMSSP in DER (1.3.6.1.5.5.2 e 1.3.6.1.4.1.311.2.2.10).
var (
	oidSPNEGO  = []byte{0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}
	oidNTLMSSP = []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}
)

// SPNEGOInit avvolge un token NTLM in una NegTokenInit con il solo
// meccanismo NTLMSSP: e' cio' che un client SMB2 manda nel primo
// SESSION_SETUP.
func SPNEGOInit(token []byte) []byte {
	mech := DER(0xa0, DER(0x30, oidNTLMSSP))
	tok := DER(0xa2, DER(0x04, token))
	init := DER(0xa0, DER(0x30, append(mech, tok...)))
	return DER(0x60, append(append([]byte{}, oidSPNEGO...), init...))
}

// SPNEGOResp avvolge un token NTLM in una NegTokenResp (responseToken),
// per il secondo SESSION_SETUP.
func SPNEGOResp(token []byte) []byte {
	return DER(0xa1, DER(0x30, DER(0xa2, DER(0x04, token))))
}

// DER codifica un TLV con lunghezza in forma definita.
func DER(tag byte, contenuto []byte) []byte {
	n := len(contenuto)
	out := []byte{tag}
	switch {
	case n < 0x80:
		out = append(out, byte(n))
	case n <= 0xff:
		out = append(out, 0x81, byte(n))
	case n <= 0xffff:
		out = append(out, 0x82, byte(n>>8), byte(n))
	default:
		out = append(out, 0x83, byte(n>>16), byte(n>>8), byte(n))
	}
	return append(out, contenuto...)
}
