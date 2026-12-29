package main

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strconv"
)

// --- BSON minimo ---------------------------------------------------------

type elem struct {
	k string
	v any
}

// codificaBSON scrive un documento con valori int32, string e bool: e'
// tutto cio' che serve ai comandi della sonda.
func codificaBSON(els []elem) []byte {
	b := []byte{0, 0, 0, 0}
	for _, e := range els {
		switch v := e.v.(type) {
		case int32:
			b = append(b, 0x10)
			b = append(append(b, e.k...), 0)
			b = binary.LittleEndian.AppendUint32(b, uint32(v))
		case string:
			b = append(b, 0x02)
			b = append(append(b, e.k...), 0)
			b = binary.LittleEndian.AppendUint32(b, uint32(len(v)+1))
			b = append(append(b, v...), 0)
		case bool:
			b = append(b, 0x08)
			b = append(append(b, e.k...), 0)
			if v {
				b = append(b, 1)
			} else {
				b = append(b, 0)
			}
		default:
			panic("tipo BSON non previsto")
		}
	}
	b = append(b, 0)
	binary.LittleEndian.PutUint32(b, uint32(len(b)))
	return b
}

const (
	maxProfonditaBSON = 16
	maxElementiBSON   = 10000
)

var errBSON = errors.New("documento BSON non valido")

// decodificaBSON legge un documento e ritorna la mappa e i byte consumati.
// I tipi che non servono (binari, decimal128, regex...) si saltano.
func decodificaBSON(b []byte, prof int) (map[string]any, int, error) {
	if prof > maxProfonditaBSON {
		return nil, 0, errors.New("documento BSON troppo annidato")
	}
	if len(b) < 5 {
		return nil, 0, errBSON
	}
	lung := int(binary.LittleEndian.Uint32(b))
	if lung < 5 || lung > len(b) || b[lung-1] != 0 {
		return nil, 0, errBSON
	}
	out := map[string]any{}
	p := 4
	for n := 0; p < lung-1; n++ {
		if n > maxElementiBSON {
			return nil, 0, errors.New("documento BSON con troppi elementi")
		}
		tipo := b[p]
		p++
		fine := p
		for fine < lung && b[fine] != 0 {
			fine++
		}
		if fine >= lung-1 {
			return nil, 0, errBSON
		}
		chiave := string(b[p:fine])
		p = fine + 1
		resto := b[p : lung-1]
		var v any
		usati := 0
		switch tipo {
		case 0x01: // double
			if len(resto) < 8 {
				return nil, 0, errBSON
			}
			v, usati = math.Float64frombits(binary.LittleEndian.Uint64(resto)), 8
		case 0x02, 0x0D, 0x0E: // string, javascript, symbol
			if len(resto) < 4 {
				return nil, 0, errBSON
			}
			l := int(binary.LittleEndian.Uint32(resto))
			if l < 1 || 4+l > len(resto) || resto[3+l] != 0 {
				return nil, 0, errBSON
			}
			v, usati = string(resto[4:3+l]), 4+l
		case 0x03, 0x04: // documento, array
			d, u, err := decodificaBSON(resto, prof+1)
			if err != nil {
				return nil, 0, err
			}
			usati = u
			if tipo == 0x03 {
				v = d
			} else {
				arr := make([]any, 0, len(d))
				for i := 0; ; i++ {
					x, ok := d[strconv.Itoa(i)]
					if !ok {
						break
					}
					arr = append(arr, x)
				}
				v = arr
			}
		case 0x05: // binario
			if len(resto) < 5 {
				return nil, 0, errBSON
			}
			l := int(binary.LittleEndian.Uint32(resto))
			if l < 0 || 5+l > len(resto) {
				return nil, 0, errBSON
			}
			v, usati = "(binario)", 5+l
		case 0x07: // ObjectId
			if len(resto) < 12 {
				return nil, 0, errBSON
			}
			v, usati = hex.EncodeToString(resto[:12]), 12
		case 0x08: // bool
			if len(resto) < 1 {
				return nil, 0, errBSON
			}
			v, usati = resto[0] != 0, 1
		case 0x09, 0x11, 0x12: // datetime, timestamp, int64
			if len(resto) < 8 {
				return nil, 0, errBSON
			}
			v, usati = int64(binary.LittleEndian.Uint64(resto)), 8
		case 0x0A, 0x06, 0xFF, 0x7F: // null, undefined, minkey, maxkey
			v = nil
		case 0x10: // int32
			if len(resto) < 4 {
				return nil, 0, errBSON
			}
			v, usati = int32(binary.LittleEndian.Uint32(resto)), 4
		case 0x13: // decimal128
			if len(resto) < 16 {
				return nil, 0, errBSON
			}
			v, usati = "(decimal128)", 16
		case 0x0B: // regex: due cstring
			c := 0
			for i := 0; i < len(resto) && c < 2; i++ {
				if resto[i] == 0 {
					c++
					usati = i + 1
				}
			}
			if c < 2 {
				return nil, 0, errBSON
			}
			v = "(regex)"
		default:
			return nil, 0, fmt.Errorf("tipo BSON 0x%02x non gestito", tipo)
		}
		out[chiave] = v
		p += usati
	}
	return out, lung, nil
}
