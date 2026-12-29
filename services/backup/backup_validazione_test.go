package backup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go-va-continous-scanner/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// TestFileNonValidi: un backup troncato, di un'altra versione o con colonne
// sconosciute viene rifiutato senza scrivere nulla.
func TestFileNonValidi(t *testing.T) {
	src := nuovoDB(t, "src.db")
	popola(t, src)
	b := esportaInMemoria(t, src, Opzioni{})
	testa, rr := righe(t, b)
	intestazione, _ := json.Marshal(testa)

	casi := map[string]struct {
		dati []byte
		msg  string
	}{
		"troncato":         {gz(t, string(intestazione)+"\n"+strings.Join(rr[:len(rr)-1], "\n")+"\n"), "manca la riga di chiusura"},
		"gzip interrotto":  {b[:len(b)/2], ""},
		"in chiaro valido": {nil, ""},
		"conti sbagliati": {gz(t, string(intestazione)+"\n"+strings.Join(rr[:3], "\n")+"\n"+rr[len(rr)-1]+"\n"),
			"la chiusura dice"},
		"versione futura": {gz(t, strings.Replace(string(intestazione), `"version":1`, `"version":99`, 1)+"\n"), "non supportata"},
		"non è un backup": {gz(t, `{"format":"altro","version":1}`+"\n"), "non è un backup"},
		"colonna sconosciuta": {gz(t, string(intestazione)+"\n"+strings.Replace(rr[0], `"row":{`, `"row":{"inventata":1,`, 1)+"\n"),
			"colonna sconosciuta"},
		"tabella sconosciuta": {gz(t, strings.Replace(string(intestazione), `"tables":[`, `"tables":["segreti",`, 1)+"\n"),
			"tabella sconosciuta"},
		"dati dopo la chiusura": {gz(t, string(intestazione)+"\n"+strings.Join(rr, "\n")+"\n"+rr[0]+"\n"), "dopo la riga di chiusura"},
	}
	for nome, c := range casi {
		t.Run(nome, func(t *testing.T) {
			dst := nuovoDB(t, "dst.db")
			if nome == "in chiaro valido" {
				// Lo stesso backup non compresso si ripristina.
				_, err := Ripristina(context.Background(), dst,
					strings.NewReader(string(intestazione)+"\n"+strings.Join(rr, "\n")+"\n"), OpzioniRipristino{})
				require.NoError(t, err)
				assert.EqualValues(t, 2, conta(t, dst, &model.Host{}))
				return
			}
			_, err := Ripristina(context.Background(), dst, bytes.NewReader(c.dati), OpzioniRipristino{})
			require.Error(t, err)
			if c.msg != "" {
				assert.Contains(t, err.Error(), c.msg)
			}
			if dst.Migrator().HasTable(&model.Host{}) {
				assert.Zero(t, conta(t, dst, &model.Host{}), "un ripristino fallito non lascia righe")
			}
		})
	}
}

// TestDatabaseNonInizializzato: l'export di un database senza le tabelle di
// checkmate fallisce con un messaggio che dice cosa fare.
func TestDatabaseNonInizializzato(t *testing.T) {
	_, err := Esporta(context.Background(), nuovoDB(t, "vuoto.db"), io.Discard, Opzioni{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "non ha la tabella services")
}

// TestContestoAnnullato: l'export si ferma se il contesto è annullato.
func TestContestoAnnullato(t *testing.T) {
	src := nuovoDB(t, "src.db")
	popola(t, src)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Esporta(ctx, src, io.Discard, Opzioni{})
	require.Error(t, err)
	assert.True(t, errors.Is(err, context.Canceled))
}

// TestCLI prova i sottocomandi con un file vero.
func TestCLI(t *testing.T) {
	src := nuovoDB(t, "src.db")
	popola(t, src)
	dst := nuovoDB(t, "dst.db")
	file := filepath.Join(t.TempDir(), "b.jsonl.gz")
	var out, errb bytes.Buffer
	ctx := context.Background()

	code := CLI(ctx, "backup", []string{"--out", file, "--runs", "--audit"}, func() *gorm.DB { return src }, nil, &out, &errb)
	require.Equal(t, 0, code, errb.String())
	st, err := os.Stat(file)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), st.Mode().Perm(), "il backup è leggibile solo dal proprietario")
	resti, _ := filepath.Glob(filepath.Join(filepath.Dir(file), ".checkmate-backup-*"))
	assert.Empty(t, resti, "nessun file temporaneo lasciato")

	out.Reset()
	code = CLI(ctx, "restore", []string{"--in", file}, func() *gorm.DB { return dst }, nil, &out, &errb)
	require.Equal(t, 0, code, errb.String())
	assert.Contains(t, out.String(), "ripristino completato")
	assert.EqualValues(t, 2, conta(t, dst, &model.WorkflowRun{}))

	errb.Reset()
	assert.Equal(t, 3, CLI(ctx, "restore", []string{"--in", file}, func() *gorm.DB { return dst }, nil, &out, &errb))
	assert.Contains(t, errb.String(), "--force")
	assert.Equal(t, 0, CLI(ctx, "restore", []string{"--in", file, "--force"}, func() *gorm.DB { return dst }, nil, &out, &errb))

	// Standard output e standard input.
	var stdout bytes.Buffer
	require.Equal(t, 0, CLI(ctx, "backup", []string{"--out", "-"}, func() *gorm.DB { return src }, nil, &stdout, &errb))
	altro := nuovoDB(t, "altro.db")
	require.Equal(t, 0, CLI(ctx, "restore", []string{"--in", "-"}, func() *gorm.DB { return altro }, &stdout, &out, &errb))
	assert.EqualValues(t, 2, conta(t, altro, &model.Host{}))

	// Argomenti sbagliati: il database non si apre nemmeno.
	nonChiamare := func() *gorm.DB { t.Fatal("il database non va aperto con argomenti non validi"); return nil }
	assert.Equal(t, 2, CLI(ctx, "backup", nil, nonChiamare, nil, &out, &errb))
	assert.Equal(t, 2, CLI(ctx, "restore", []string{"--in"}, nonChiamare, nil, &out, &errb))
	assert.Equal(t, 2, CLI(ctx, "backup", []string{"--out", "x", "extra"}, nonChiamare, nil, &out, &errb))
}
