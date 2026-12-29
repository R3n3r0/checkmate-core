package identita

import (
	"strconv"
	"strings"
)

// String è la forma stabile dell'identità, quella che si salva:
// "persona:sub=<subject>;email=<email>" (senza il campo che manca),
// "apikey:id=<ID>;nome=<nome>", "token", "ignoto"; "" per nessuno. Nei
// valori %, ;, = e , sono scritti come %25, %3B, %3D e %2C.
func (i Identita) String() string {
	var campi []string
	add := func(k, v string) {
		if v != "" {
			campi = append(campi, k+"="+escape(v))
		}
	}
	switch i.Tipo {
	case Persona:
		add("sub", i.Sub)
		add("email", i.Email)
	case APIKey:
		if i.ID != 0 {
			add("id", strconv.FormatUint(uint64(i.ID), 10))
		}
		add("nome", i.Nome)
	case Token, Ignoto:
		return i.Tipo
	default:
		return ""
	}
	return i.Tipo + ":" + strings.Join(campi, ";")
}

// Codifica scrive le identità separate da virgole, saltando quelle vuote e
// i doppioni, entro MaxCodifica: un'identità che non ci sta resta fuori
// intera (con le lunghezze massime dei campi ne stanno sempre almeno una).
func Codifica(ids []Identita) string {
	var b strings.Builder
	var viste []Identita
	for _, i := range ids {
		s := i.String()
		if s == "" || contiene(viste, i) {
			continue
		}
		n := len(s)
		if b.Len() > 0 {
			n++
		}
		if b.Len()+n > MaxCodifica {
			continue
		}
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		b.WriteString(s)
		viste = append(viste, i)
	}
	return b.String()
}

// Decodifica legge Codifica; le parti che non si leggono restano fuori.
func Decodifica(s string) []Identita {
	var out []Identita
	for _, parte := range strings.Split(s, ",") {
		if i, ok := leggi(strings.TrimSpace(parte)); ok {
			out = append(out, i)
		}
	}
	return out
}

// leggi legge String.
func leggi(s string) (Identita, bool) {
	switch s {
	case "":
		return Identita{}, false
	case Token, Ignoto:
		return Identita{Tipo: s}, true
	}
	tipo, resto, ok := strings.Cut(s, ":")
	if !ok {
		return Identita{}, false
	}
	campi := map[string]string{}
	for _, c := range strings.Split(resto, ";") {
		k, v, ok := strings.Cut(c, "=")
		if !ok {
			return Identita{}, false
		}
		campi[k] = unescape(v)
	}
	switch tipo {
	case Persona:
		i := DiPersona(campi["sub"], campi["email"])
		return i, !i.Vuota()
	case APIKey:
		var id uint64
		if v := campi["id"]; v != "" {
			n, err := strconv.ParseUint(v, 10, 32)
			if err != nil {
				return Identita{}, false
			}
			id = n
		}
		i := DiAPIKey(uint(id), campi["nome"])
		return i, !i.Vuota()
	}
	return Identita{}, false
}

var (
	escaper   = strings.NewReplacer("%", "%25", ";", "%3B", "=", "%3D", ",", "%2C")
	unescaper = strings.NewReplacer("%25", "%", "%3B", ";", "%3D", "=", "%2C", ",")
)

func escape(s string) string { return escaper.Replace(s) }

// unescape è l'inverso di escape: un % non seguito da uno dei codici resta
// com'è (non lo produce escape).
func unescape(s string) string { return unescaper.Replace(s) }
