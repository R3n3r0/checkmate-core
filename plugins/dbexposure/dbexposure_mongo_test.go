package main

import (
	"encoding/binary"
	"io"
	"math"
	"net"
	"strconv"
	"sync"
)

// --- MongoDB finto -------------------------------------------------------

// bsonT codifica documenti di test: coppie chiave/valore con valori string,
// int32, float64, bool, documenti annidati ([]any di coppie, via doc) e
// array (arr).
type docT []any
type arrT []any

func bsonT(d docT) []byte {
	b := []byte{0, 0, 0, 0}
	for i := 0; i+1 < len(d); i += 2 {
		k := d[i].(string)
		switch v := d[i+1].(type) {
		case string:
			b = append(append(append(b, 0x02), k...), 0)
			b = binary.LittleEndian.AppendUint32(b, uint32(len(v)+1))
			b = append(append(b, v...), 0)
		case int32:
			b = append(append(append(b, 0x10), k...), 0)
			b = binary.LittleEndian.AppendUint32(b, uint32(v))
		case float64:
			b = append(append(append(b, 0x01), k...), 0)
			b = binary.LittleEndian.AppendUint64(b, math.Float64bits(v))
		case bool:
			b = append(append(append(b, 0x08), k...), 0)
			if v {
				b = append(b, 1)
			} else {
				b = append(b, 0)
			}
		case docT:
			b = append(append(append(b, 0x03), k...), 0)
			b = append(b, bsonT(v)...)
		case arrT:
			var d2 docT
			for j, x := range v {
				d2 = append(d2, strconv.Itoa(j), x)
			}
			b = append(append(append(b, 0x04), k...), 0)
			b = append(b, bsonT(d2)...)
		default:
			panic("tipo non previsto")
		}
	}
	b = append(b, 0)
	binary.LittleEndian.PutUint32(b, uint32(len(b)))
	return b
}

type mongoFinto struct {
	auth       bool // listDatabases richiede autenticazione
	senzaHello bool // server vecchio: hello sconosciuto
	mu         sync.Mutex
	comandi    []string
}

func (m *mongoFinto) gestisci(c net.Conn) {
	for {
		var testa [16]byte
		if _, err := io.ReadFull(c, testa[:]); err != nil {
			return
		}
		lung := binary.LittleEndian.Uint32(testa[:])
		id := binary.LittleEndian.Uint32(testa[4:])
		corpo := make([]byte, lung-16)
		if _, err := io.ReadFull(c, corpo); err != nil {
			return
		}
		doc, _, err := decodificaBSON(corpo[5:], 0)
		if err != nil {
			return
		}
		var nome string
		for _, k := range []string{"hello", "isMaster", "buildInfo", "listDatabases"} {
			if _, ok := doc[k]; ok {
				nome = k
			}
		}
		m.mu.Lock()
		m.comandi = append(m.comandi, nome)
		m.mu.Unlock()
		var r docT
		switch {
		case nome == "hello" && m.senzaHello:
			r = docT{"ok", float64(0), "errmsg", "no such command: 'hello'", "code", int32(59), "codeName", "CommandNotFound"}
		case nome == "hello" || nome == "isMaster":
			r = docT{"ismaster", true, "maxWireVersion", int32(21), "setName", "rs0", "ok", float64(1)}
		case nome == "buildInfo":
			r = docT{"version", "7.0.5", "ok", float64(1)}
		case nome == "listDatabases" && m.auth:
			r = docT{"ok", float64(0), "errmsg", "command listDatabases requires authentication", "code", int32(13), "codeName", "Unauthorized"}
		case nome == "listDatabases":
			r = docT{"databases", arrT{docT{"name", "admin"}, docT{"name", "clienti"}}, "ok", float64(1)}
		default:
			r = docT{"ok", float64(0)}
		}
		d := bsonT(r)
		out := binary.LittleEndian.AppendUint32(nil, uint32(16+4+1+len(d)))
		out = binary.LittleEndian.AppendUint32(out, 99)
		out = binary.LittleEndian.AppendUint32(out, id)
		out = binary.LittleEndian.AppendUint32(out, opMsg)
		out = binary.LittleEndian.AppendUint32(out, 0)
		out = append(out, 0)
		out = append(out, d...)
		c.Write(out)
	}
}
