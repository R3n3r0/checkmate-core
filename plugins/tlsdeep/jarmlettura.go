package main

// Lettura della risposta JARM (read_packet / extract_extension_info di
// jarm.py): dalla risposta del server si ricava "suite|versione|alpn|
// estensioni".

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net"
	"strings"
)

// maxRispostaJARM e' quanto jarm.py legge della risposta (sock.recv(1484)).
const maxRispostaJARM = 1484

// leggiRispostaJARM legge fino a 1484 byte: si ferma quando il primo record
// e' completo, come una recv che riceve il volo del server.
func leggiRispostaJARM(c net.Conn) []byte {
	buf := make([]byte, maxRispostaJARM)
	n := 0
	for n < maxRispostaJARM {
		k, err := c.Read(buf[n:])
		n += k
		if n >= 5 && n >= 5+int(binary.BigEndian.Uint16(buf[3:5])) {
			break
		}
		if err != nil {
			break
		}
	}
	return buf[:n]
}

// letturaJARM e' read_packet di jarm.py: "suite|versione|alpn|estensioni".
func letturaJARM(d []byte) string {
	if len(d) == 0 || d[0] == 21 {
		return "|||"
	}
	if len(d) < 6 || d[0] != 22 || d[5] != 2 {
		return "|||"
	}
	if len(d) < 44 {
		return "|||"
	}
	lunghezza := int(binary.BigEndian.Uint16(d[3:5]))
	c := int(d[43])
	if len(d) < c+46 {
		return "|||"
	}
	suite := hex.EncodeToString(d[c+44 : c+46])
	versione := hex.EncodeToString(d[9:11])
	ext, ok := estensioniLette(d, c, lunghezza)
	if !ok {
		return "|||"
	}
	return suite + "|" + versione + "|" + ext
}

// estensioniLette e' extract_extension_info. ok falso corrisponde a
// un'eccezione diversa da IndexError in Python, che fa valere "|||".
func estensioniLette(d []byte, c, lunghezza int) (string, bool) {
	at := func(i int) (byte, bool) {
		if i < 0 || i >= len(d) {
			return 0, false
		}
		return d[i], true
	}
	if b, ok := at(c + 47); !ok {
		return "|", true
	} else if b == 11 {
		return "|", true
	}
	if fetta(d, c+50, c+53) == "0eac0b" || fetta(d, 82, 85) == "0ff00b" {
		return "|", true
	}
	if c+42 >= lunghezza {
		return "|", true
	}
	conta := 49 + c
	lb := fettaByte(d, c+47, c+49)
	if len(lb) == 0 {
		return "", false
	}
	l := intero(lb)
	massimo := l + (conta - 1)
	var tipi [][]byte
	var valori [][]byte
	for conta < massimo {
		if conta >= len(d) {
			// Python: data[count:count+2] vuoto, poi int("") fallisce.
			return "", false
		}
		tipi = append(tipi, fettaByte(d, conta, conta+2))
		el := fettaByte(d, conta+2, conta+4)
		if len(el) == 0 {
			return "", false
		}
		n := intero(el)
		if n == 0 {
			conta += 4
			valori = append(valori, nil)
		} else {
			valori = append(valori, fettaByte(d, conta+4, conta+4+n))
			conta += n + 4
		}
	}
	alpn := ""
	for i, t := range tipi {
		if bytes.Equal(t, []byte{0x00, 0x10}) {
			if len(valori[i]) > 3 {
				alpn = string(valori[i][3:])
			}
			break
		}
	}
	nomi := make([]string, len(tipi))
	for i, t := range tipi {
		nomi[i] = hex.EncodeToString(t)
	}
	return alpn + "|" + strings.Join(nomi, "-"), true
}

func fettaByte(d []byte, a, b int) []byte {
	if a >= len(d) || a < 0 {
		return nil
	}
	if b > len(d) {
		b = len(d)
	}
	return d[a:b]
}

func fetta(d []byte, a, b int) string { return hex.EncodeToString(fettaByte(d, a, b)) }

func intero(b []byte) int {
	n := 0
	for _, x := range b {
		n = n<<8 | int(x)
	}
	return n
}
