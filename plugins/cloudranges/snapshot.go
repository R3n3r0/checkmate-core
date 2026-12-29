package cloudranges

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// Snapshot

//go:embed snapshot.tsv.gz
var snapshotGz []byte

// snapshot decodifica una volta lo snapshot embedded. Formato: righe
// "# <provider> <versione> <data RFC3339>" di intestazione e righe
// "provider\tprefisso\tservizio\tregione".
func snapshot() (map[string]*elenco, error) {
	snapOnce.Do(func() { snap, snapErr = leggiSnapshot(snapshotGz) })
	return snap, snapErr
}

// leggiSnapshot decodifica uno snapshot.
func leggiSnapshot(gz []byte) (map[string]*elenco, error) {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, errors.New("snapshot cloudranges illeggibile")
	}
	defer zr.Close()
	out := map[string]*elenco{}
	sc := bufio.NewScanner(zr)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		riga := sc.Text()
		if strings.HasPrefix(riga, "# ") {
			parti := strings.Fields(riga[2:])
			if len(parti) == 3 && noto(parti[0]) {
				e := &elenco{versione: strings.Trim(parti[1], "-")}
				e.letto, _ = time.Parse(time.RFC3339, parti[2])
				out[parti[0]] = e
			}
			continue
		}
		c := strings.Split(riga, "\t")
		if len(c) != 4 || out[c[0]] == nil {
			continue
		}
		e := out[c[0]]
		if err := aggiungi(&e.intervalli, c[0], c[1], c[2], c[3]); err != nil {
			return nil, err
		}
	}
	if err := sc.Err(); err != nil {
		return nil, errors.New("snapshot cloudranges troncato")
	}
	return out, nil
}

// ScriviSnapshot produce lo snapshot (gzip) degli elenchi dati, nell'ordine di
// Tutti. versioni e date sono per provider.
func ScriviSnapshot(iv map[string][]Intervallo, versioni map[string]string, data time.Time) ([]byte, error) {
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	w := bufio.NewWriter(zw)
	for _, p := range Tutti {
		v := versioni[p]
		if v == "" {
			v = "-"
		}
		fmt.Fprintf(w, "# %s %s %s\n", p, strings.ReplaceAll(v, " ", "_"), data.UTC().Format(time.RFC3339))
		lista := append([]Intervallo{}, iv[p]...)
		sort.SliceStable(lista, func(i, j int) bool { return lista[i].Prefisso.String() < lista[j].Prefisso.String() })
		for _, x := range lista {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", p, x.Prefisso, x.Servizio, x.Regione)
		}
	}
	if err := w.Flush(); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
