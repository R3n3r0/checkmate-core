package backup

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// esporta fa il backup di db in memoria.
func esportaInMemoria(t *testing.T, db *gorm.DB, op Opzioni) []byte {
	t.Helper()
	var buf bytes.Buffer
	_, err := Esporta(context.Background(), db, &buf, op)
	require.NoError(t, err)
	return buf.Bytes()
}

// righe decomprime un backup e ne ritorna le righe dopo l'intestazione.
func righe(t *testing.T, b []byte) (Intestazione, []string) {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	require.NoError(t, err)
	sc := bufio.NewScanner(zr)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	require.True(t, sc.Scan())
	var testa Intestazione
	require.NoError(t, json.Unmarshal(sc.Bytes(), &testa))
	var out []string
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	require.NoError(t, sc.Err())
	return testa, out
}

func gz(t *testing.T, testo string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, err := zw.Write([]byte(testo))
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func conta(t *testing.T, db *gorm.DB, m any) int64 {
	t.Helper()
	var n int64
	require.NoError(t, db.Unscoped().Model(m).Count(&n).Error)
	return n
}

func nomeTipo(m any) string { return reflect.TypeOf(m).Elem().Name() }
