package ntlminfo

import (
	"encoding/binary"
)

// ---------------------------------------------------------------------------
// Server finti

// Challenge costruisce un CHALLENGE come lo manderebbe un server: serve ai
// test dei plugin, che simulano il server senza rete. v nil = senza VERSION.
func Challenge(info Info, v *Versione) []byte {
	const intest = 56
	nome := UTF16(info.TargetName)
	var ti []byte
	for _, p := range []struct {
		id uint16
		s  string
	}{
		{avDominioNetBIOS, info.DominioNetBIOS}, {avNomeNetBIOS, info.NomeNetBIOS},
		{avDominioDNS, info.DominioDNS}, {avNomeDNS, info.NomeDNS}, {avAlberoDNS, info.AlberoDNS},
	} {
		if p.s == "" {
			continue
		}
		u := UTF16(p.s)
		ti = binary.LittleEndian.AppendUint16(ti, p.id)
		ti = binary.LittleEndian.AppendUint16(ti, uint16(len(u)))
		ti = append(ti, u...)
	}
	ti = append(ti, 0, 0, 0, 0)
	flags := uint32(FlagUnicode | FlagRichiestaTarget | FlagNTLM | FlagSessioneEstesa | FlagTargetInfo | Flag128 | Flag56)
	if v != nil {
		flags |= FlagVersione
	}
	b := append([]byte{}, Firma...)
	b = binary.LittleEndian.AppendUint32(b, 2)
	b = append(b, campo(uint16(len(nome)), intest)...)
	b = binary.LittleEndian.AppendUint32(b, flags)
	b = append(b, Casuale(8)...)
	b = append(b, make([]byte, 8)...)
	b = append(b, campo(uint16(len(ti)), uint32(intest+len(nome)))...)
	if v != nil {
		b = append(b, v.Major, v.Minor)
		b = binary.LittleEndian.AppendUint16(b, v.Build)
		b = append(b, 0, 0, 0, v.Revisione)
	} else {
		b = append(b, make([]byte, 8)...)
	}
	b = append(b, nome...)
	return append(b, ti...)
}
