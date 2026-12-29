package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
)

// --- MongoDB -------------------------------------------------------------

const opMsg = 2013

func sondaMongo(ctx context.Context, host string, porta int) Esito {
	conn, chiudi, err := connetti(ctx, host, porta)
	if err != nil {
		return esitoConnessione(err)
	}
	defer chiudi()
	return DialogoMongo(ctx, conn)
}

// DialogoMongo manda, con OP_MSG, hello (isMaster sui server che non lo
// conoscono), buildInfo per la versione e listDatabases con nameOnly. Sono
// comandi di sola lettura; hello e buildInfo sono ammessi senza
// autenticazione anche quando l'autenticazione e' attiva, listDatabases no.
func DialogoMongo(ctx context.Context, conn io.ReadWriter) Esito {
	m := &mongo{conn: conn}
	h, err := m.comando(elem{"hello", int32(1)}, elem{"$db", "admin"})
	if err != nil {
		return esitoDialogo(ctx, err)
	}
	if !okMongo(h) {
		if h, err = m.comando(elem{"isMaster", int32(1)}, elem{"$db", "admin"}); err != nil {
			return esitoDialogo(ctx, err)
		}
	}
	if _, ok := h["maxWireVersion"]; !okMongo(h) || !ok {
		return Esito{Stato: statoAltro, Nota: "porta aperta, risposta a hello non riconosciuta"}
	}
	e := Esito{Evidenza: map[string]any{"max_wire_version": numero(h["maxWireVersion"])}}
	if s, ok := h["setName"].(string); ok {
		e.Evidenza["replica_set"] = tronca(s, maxLungNome)
	}
	if bi, err := m.comando(elem{"buildInfo", int32(1)}, elem{"$db", "admin"}); err == nil && okMongo(bi) {
		if v, ok := bi["version"].(string); ok {
			e.Versione = tronca(v, 40)
		}
	}
	ld, err := m.comando(elem{"listDatabases", int32(1)}, elem{"nameOnly", true}, elem{"$db", "admin"})
	if err != nil {
		e.Stato, e.Nota = statoRilevato, "hello accettato, listDatabases senza risposta"
		return e
	}
	if okMongo(ld) {
		var elenco []string
		if dbs, ok := ld["databases"].([]any); ok {
			for _, d := range dbs {
				if dm, ok := d.(map[string]any); ok {
					if n, ok := dm["name"].(string); ok {
						elenco = append(elenco, n)
					}
				}
			}
		}
		e.Stato, e.Nota = statoEsposto, fmt.Sprintf("listDatabases accettato senza credenziali (%d database)", len(elenco))
		e.Evidenza["databases"] = nomi(elenco)
		e.Evidenza["databases_total"] = len(elenco)
		return e
	}
	codice := int(numero(ld["code"]))
	msg, _ := ld["errmsg"].(string)
	nomeCodice, _ := ld["codeName"].(string)
	if codice == 13 || codice == 18 || strings.Contains(strings.ToLower(msg), "auth") {
		e.Stato, e.Nota = statoAuth, "listDatabases richiede autenticazione"
		return e
	}
	e.Stato, e.Nota = statoRilevato, "hello accettato, listDatabases rifiutato ("+tronca(nomeCodice, 40)+")"
	return e
}

type mongo struct {
	conn io.ReadWriter
	id   int32
}

// comando manda un OP_MSG con una sola sezione di tipo 0 e legge la risposta.
func (m *mongo) comando(els ...elem) (map[string]any, error) {
	m.id++
	doc := codificaBSON(els)
	lung := 16 + 4 + 1 + len(doc)
	b := make([]byte, 0, lung)
	b = binary.LittleEndian.AppendUint32(b, uint32(lung))
	b = binary.LittleEndian.AppendUint32(b, uint32(m.id))
	b = binary.LittleEndian.AppendUint32(b, 0) // responseTo
	b = binary.LittleEndian.AppendUint32(b, opMsg)
	b = binary.LittleEndian.AppendUint32(b, 0) // flagBits
	b = append(b, 0)                           // sezione: corpo
	b = append(b, doc...)
	if _, err := m.conn.Write(b); err != nil {
		return nil, err
	}
	return LeggiOpMsg(m.conn, m.id)
}

// LeggiOpMsg legge una risposta OP_MSG e ne decodifica la sezione corpo.
func LeggiOpMsg(r io.Reader, id int32) (map[string]any, error) {
	var testa [16]byte
	if _, err := io.ReadFull(r, testa[:]); err != nil {
		return nil, err
	}
	lung := binary.LittleEndian.Uint32(testa[0:])
	risposta := int32(binary.LittleEndian.Uint32(testa[8:]))
	codice := binary.LittleEndian.Uint32(testa[12:])
	if codice != opMsg {
		return nil, fmt.Errorf("opcode %d, atteso OP_MSG", codice)
	}
	if lung < 16+4+1+5 || lung > maxMongo {
		return nil, fmt.Errorf("lunghezza del messaggio %d fuori scala", lung)
	}
	if risposta != id {
		return nil, fmt.Errorf("risposta a una richiesta diversa (%d, attesa %d)", risposta, id)
	}
	corpo := make([]byte, lung-16)
	if _, err := io.ReadFull(r, corpo); err != nil {
		return nil, err
	}
	flag := binary.LittleEndian.Uint32(corpo)
	corpo = corpo[4:]
	if flag&1 != 0 { // checksumPresent: CRC-32C in coda, non verificato
		if len(corpo) < 4 {
			return nil, errors.New("messaggio troncato")
		}
		corpo = corpo[:len(corpo)-4]
	}
	if len(corpo) < 1 || corpo[0] != 0 {
		return nil, errors.New("la prima sezione non e' un corpo")
	}
	doc, _, err := decodificaBSON(corpo[1:], 0)
	return doc, err
}

func okMongo(m map[string]any) bool { return numero(m["ok"]) == 1 }

func numero(v any) float64 {
	switch t := v.(type) {
	case float64:
		return t
	case int32:
		return float64(t)
	case int64:
		return float64(t)
	case bool:
		if t {
			return 1
		}
	}
	return 0
}
