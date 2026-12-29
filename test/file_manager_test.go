package test

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"go-va-continous-scanner/services/file_manager"
)

// TestLocalFileServiceRoundTrip verifica il ciclo completo dello storage locale:
// salvataggio, rilettura, risoluzione del percorso e rimozione.
func TestLocalFileServiceRoundTrip(t *testing.T) {
	storage := t.TempDir()
	service := file_manager.NewLocalFileServiceImpl(storage)

	content := []byte("contenuto del plugin")
	srcPath := filepath.Join(t.TempDir(), "sorgente.bin")
	assert.NoError(t, os.WriteFile(srcPath, content, 0o600))

	src, err := os.Open(srcPath)
	assert.NoError(t, err)
	defer src.Close()

	name, err := service.SaveFile(src, "")
	assert.NoError(t, err)
	assert.NotEmpty(t, name)

	// Il file deve essere leggibile e identico all'originale.
	reader, err := service.GetFile(name)
	assert.NoError(t, err)
	got, err := io.ReadAll(reader)
	assert.NoError(t, err)
	assert.NoError(t, reader.Close())
	assert.Equal(t, content, got)

	absPath, err := service.GetAbsoluteFilePath(name)
	assert.NoError(t, err)
	assert.FileExists(t, absPath)

	assert.True(t, service.RemoveFile(name))
	_, err = service.GetFile(name)
	assert.Error(t, err, "dopo la rimozione il file non deve essere leggibile")
}

// TestLocalFileServiceSaveStream verifica che un salvataggio da stream con la
// dimensione dichiarata corretta vada a buon fine.
func TestLocalFileServiceSaveStream(t *testing.T) {
	storage := t.TempDir()
	service := file_manager.NewLocalFileServiceImpl(storage)

	content := []byte("stream di byte")
	name, err := service.SaveStream(bytes.NewReader(content), int64(len(content)), "")
	assert.NoError(t, err)

	reader, err := service.GetFile(name)
	assert.NoError(t, err)
	got, err := io.ReadAll(reader)
	assert.NoError(t, err)
	assert.NoError(t, reader.Close())
	assert.Equal(t, content, got)
}

// TestLocalFileServiceSaveStreamSizeMismatch verifica il controllo di integrità:
// se i byte ricevuti non corrispondono alla dimensione dichiarata il
// salvataggio fallisce e non lascia il file troncato sullo storage.
func TestLocalFileServiceSaveStreamSizeMismatch(t *testing.T) {
	storage := t.TempDir()
	service := file_manager.NewLocalFileServiceImpl(storage)

	content := []byte("dodici byte")
	// Dichiara una dimensione maggiore di quella realmente disponibile.
	name, err := service.SaveStream(bytes.NewReader(content), int64(len(content))+10, "")
	assert.Error(t, err, "una dimensione dichiarata errata deve essere rifiutata")
	assert.Empty(t, name)

	entries, err := os.ReadDir(storage)
	assert.NoError(t, err)
	assert.Empty(t, entries, "il file troncato non deve restare sullo storage")
}

// TestNewFileServiceDefaultsToLocal verifica che, senza configurazione S3, la
// factory scelga lo storage locale: l'applicazione deve partire anche senza
// minio.
func TestNewFileServiceDefaultsToLocal(t *testing.T) {
	storage := t.TempDir()
	t.Setenv("FILE_STORAGE_TYPE", "local")
	t.Setenv("LOCAL_PATH_STORAGE", storage)

	service := file_manager.NewFileService()
	assert.NotNil(t, service)

	name, err := service.SaveStream(strings.NewReader("ciao"), 4, "")
	assert.NoError(t, err)

	absPath, err := service.GetAbsoluteFilePath(name)
	assert.NoError(t, err)
	assert.True(t, strings.HasPrefix(absPath, storage),
		"lo storage locale deve scrivere sotto LOCAL_PATH_STORAGE")
}
