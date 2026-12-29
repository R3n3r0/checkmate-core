package plugins

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/pluginhost"
)

// Install scrive il binario caricato via upload nella install dir e lo installa.
// È il percorso REMOTO: applica la policy di firma. signatureB64 è la firma
// ed25519 del binario (opzionale per i non fidati, obbligatoria per i fidati).
//
// Il nome del file scelto dal client non determina mai il percorso su disco:
// prima si scriveva in installDir/<filename> con O_TRUNC, quindi un upload con
// lo stesso nome di un plugin installato lo sovrascriveva, e se poi falliva lo
// cancellava. Ora il contenuto viene letto una volta, checksum e firma si
// calcolano su quei byte, che finiscono in un temporaneo creato con O_EXCL e
// poi rinominato sul nome derivato dallo sha256. Così il file verificato è lo
// stesso che viene caricato, e due upload concorrenti non possono scambiarsi
// il binario fra verifica e caricamento.
func (s *Service) Install(filename string, content io.Reader, rt pluginhost.Runtime, trust model.PluginTrust, signatureB64, rootFS string) (*model.InstalledPlugin, error) {
	if err := enforceTrust(rt, trust); err != nil {
		return nil, err
	}
	if err := s.requireSandbox(rt, trust, rootFS); err != nil {
		return nil, err
	}

	data, err := io.ReadAll(io.LimitReader(content, maxPluginSize+1))
	if err != nil {
		return nil, fmt.Errorf("lettura binario: %w", err)
	}
	if len(data) > maxPluginSize {
		return nil, fmt.Errorf("binario troppo grande (massimo %d MiB)", maxPluginSize>>20)
	}

	opts := installOpts{
		runtime:          rt,
		trust:            trust,
		signatureB64:     signatureB64,
		requireSignature: trust == model.TrustTrusted,
		rootFS:           rootFS,
	}
	chk, err := s.checkData(data, opts)
	if err != nil {
		return nil, err
	}
	opts.checked = &chk

	dst, err := s.storeUpload(data, chk.checksum, rt)
	if err != nil {
		return nil, err
	}
	logger.LogInfo(fmt.Sprintf("upload plugin %q salvato come %s", filename, filepath.Base(dst)))

	rec, err := s.install(dst, opts)
	if err != nil {
		// Il file è condiviso per contenuto: lo si rimuove solo se nessun
		// plugin installato lo usa.
		s.removeIfUnreferenced(dst)
		return nil, err
	}
	// Plugin già installato da un altro percorso: il file appena scritto non
	// serve a nessuno.
	if rec == nil || rec.Path != dst {
		s.removeIfUnreferenced(dst)
	}
	return rec, nil
}

// storeUpload scrive data nella install dir con un nome derivato dal checksum
// e ritorna il percorso finale. Le scritture passano da un temporaneo esclusivo:
// in caso di errore si rimuove solo quello, mai un file già installato.
func (s *Service) storeUpload(data []byte, checksum string, rt pluginhost.Runtime) (string, error) {
	// 0o700: la directory è dello scanner, che è l'unico a dover scrivere e
	// leggere i binari. Nel rootfs il plugin riceve una copia.
	if err := os.MkdirAll(s.installDir, 0o700); err != nil {
		return "", fmt.Errorf("creazione install dir: %w", err)
	}
	name := checksum
	switch rt {
	case pluginhost.RuntimeSo:
		name += ".so"
	case pluginhost.RuntimeWasm:
		name += ".wasm"
	}
	dst := filepath.Join(s.installDir, name)

	tmp, err := os.CreateTemp(s.installDir, ".upload-*")
	if err != nil {
		return "", fmt.Errorf("scrittura binario: %w", err)
	}
	tmpPath := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return "", fmt.Errorf("scrittura binario: %w", err)
	}
	if err := tmp.Chmod(0o755); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	// Se dst esiste già ha lo stesso contenuto (il nome è il suo sha256):
	// sostituirlo è innocuo e il rename è atomico.
	if err := os.Rename(tmpPath, dst); err != nil {
		return "", fmt.Errorf("installazione binario: %w", err)
	}
	committed = true
	return dst, nil
}
