package test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/plugins"

	"github.com/stretchr/testify/assert"
)

// TestInstallFromRepoByTag copre il percorso completo: clone del tag,
// compilazione, salvataggio del binario e registrazione del plugin.
func TestInstallFromRepoByTag(t *testing.T) {
	service, registry := repoInstallService(t)
	source := publishPluginRepo(t, "", true)

	rec, err := service.InstallFromRepo(context.Background(), plugins.RepoInstallOptions{
		RepoURL: source,
		Tag:     "v1.0.0",
	})
	assert.NoError(t, err)
	if rec == nil {
		t.Fatal("nessun record di installazione restituito")
	}

	// Un plugin compilato da sorgente remota non è firmabile: deve restare
	// untrusted e girare isolato.
	assert.Equal(t, "repo-plugin@subprocess", rec.EntryID)
	assert.Equal(t, string(pluginhost.RuntimeSubprocess), rec.Runtime)
	assert.Equal(t, model.TrustUntrusted, rec.Trust)
	assert.False(t, rec.Signed)
	assert.NotEmpty(t, rec.Checksum)

	// Il binario salvato non deve avere l'estensione .so, che il seed
	// interpreterebbe come plugin fidato da caricare in-process.
	assert.NotEqual(t, ".so", filepath.Ext(rec.Path))

	// Il plugin deve essere davvero eseguibile attraverso il registry.
	entry, ok := registry.Get(rec.EntryID)
	assert.True(t, ok, "il plugin deve essere nel registry")
	assert.Equal(t, "repo-plugin", entry.Manifest.Name)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := registry.Execute(ctx, rec.EntryID, plugincontract.Input{})
	assert.NoError(t, err)
	assert.Equal(t, "compilato dal repository", out.Data["esito"])

	// La disinstallazione deve rimuovere anche il binario dallo storage, che
	// prima restava per sempre in LOCAL_PATH_STORAGE o nel bucket S3.
	assert.NotEmpty(t, rec.StorageObject)
	assert.FileExists(t, rec.Path)
	assert.NoError(t, service.Uninstall(rec.EntryID))
	assert.NoFileExists(t, rec.Path)
}

// TestInstallFromRepoSubPath verifica la compilazione di un package annidato in
// entrambe le forme di repository: modulo alla radice (monorepo) e modulo
// dentro il sottodirectory.
func TestInstallFromRepoSubPath(t *testing.T) {
	casi := []struct {
		nome         string
		moduleAtRoot bool
	}{
		{"modulo alla radice", true},
		{"modulo nel sottodirectory", false},
	}
	for _, c := range casi {
		t.Run(c.nome, func(t *testing.T) {
			service, _ := repoInstallService(t)
			source := publishPluginRepo(t, "cmd/plugin", c.moduleAtRoot)

			rec, err := service.InstallFromRepo(context.Background(), plugins.RepoInstallOptions{
				RepoURL: source,
				Tag:     "v1.0.0",
				SubPath: "cmd/plugin",
			})
			assert.NoError(t, err)
			if rec == nil {
				t.Fatal("nessun record di installazione restituito")
			}
			assert.Equal(t, "repo-plugin@subprocess", rec.EntryID)
			assert.NoError(t, service.Uninstall(rec.EntryID))
		})
	}
}

// TestReinstallDopoUninstall è la regressione del caso in cui disinstallare e
// reinstallare lo stesso plugin falliva: Uninstall faceva un soft-delete, ma
// EntryID ha un indice univoco, quindi la riga cancellata continuava a occupare
// il nome e l'installazione successiva sbatteva contro il vincolo.
func TestReinstallDopoUninstall(t *testing.T) {
	service, registry := repoInstallService(t)
	source := publishPluginRepo(t, "", true)

	opts := plugins.RepoInstallOptions{RepoURL: source, Tag: "v1.0.0"}

	first, err := service.InstallFromRepo(context.Background(), opts)
	assert.NoError(t, err)
	if first == nil {
		t.Fatal("prima installazione non riuscita")
	}
	assert.NoError(t, service.Uninstall(first.EntryID))
	assert.False(t, registry.Has(first.EntryID))

	second, err := service.InstallFromRepo(context.Background(), opts)
	assert.NoError(t, err, "reinstallare un plugin disinstallato deve funzionare")
	if second == nil {
		t.Fatal("seconda installazione non riuscita")
	}
	assert.Equal(t, first.EntryID, second.EntryID)
	assert.True(t, registry.Has(second.EntryID))

	assert.NoError(t, service.Uninstall(second.EntryID))
}
