package pluginhost

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Questo file gestisce il rootfs dedicato a un plugin: la directory che contiene
// le sue dipendenze di sistema.
//
// L'idea è che un plugin possa avere i binari che gli servono (nmap, nikto, ...)
// senza che l'host venga modificato per accontentarlo. Le dipendenze vivono in
// PLUGIN_DEPS_DIR/<entryID>/ e il plugin viene eseguito in chroot lì dentro:
// l'host non viene mai toccato e il plugin non vede il filesystem dell'host.
//
// L'host NON popola il rootfs da sé e non installa nulla per conto del plugin:
// preparare il rootfs è un'azione dell'operatore. Qui ci si limita a usarlo e a
// verificare che contenga quanto il manifest dichiara di richiedere.

// pathDirs sono le directory in cui si cercano i comandi dichiarati in
// Manifest.Requires, relative alla radice del rootfs.
var pathDirs = []string{"bin", "sbin", "usr/bin", "usr/sbin", "usr/local/bin", "usr/local/sbin"}

// rootfsNameRe è la forma ammessa per il nome di un rootfs: niente separatori
// e niente nomi che iniziano con un punto. "." e ".." darebbero come rootfs la
// deps dir stessa o la directory che la contiene.
var rootfsNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._@-]*$`)

// ValidRootfsName indica se name è utilizzabile come nome di rootfs sotto la
// deps dir. Il nome arriva anche dal client (campo "rootfs" dell'API): va
// validato, non ripulito, perché un nome riscritto punterebbe a un rootfs
// diverso da quello richiesto.
func ValidRootfsName(name string) bool {
	return len(name) <= 200 && rootfsNameRe.MatchString(name)
}

// RootDirFor ritorna il rootfs del plugin dentro depsDir, se esiste. Il nome
// deve rispettare ValidRootfsName ("nome@runtime" va bene così com'è).
//
// Ritorna stringa vuota quando non c'è rootfs o il nome non è valido: in quel
// caso il plugin gira come semplice subprocess, senza chroot.
func RootDirFor(depsDir, entryID string) string {
	if depsDir == "" || !ValidRootfsName(entryID) {
		return ""
	}
	dir := filepath.Join(depsDir, entryID)
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return ""
	}
	return dir
}

// prepareRootfs copia il binario del plugin dentro il rootfs e ritorna il
// percorso da eseguire, visto da dentro il chroot.
//
// Il passaggio è necessario perché il kernel risolve il percorso
// dell'eseguibile DOPO il chroot: un binario che sta solo sull'host non
// sarebbe raggiungibile.
func prepareRootfs(rootDir, binaryPath string) (string, error) {
	dst := filepath.Join(rootDir, filepath.Clean(rootfsPluginPath))
	if err := copyExecutable(binaryPath, dst); err != nil {
		return "", fmt.Errorf("preparazione rootfs %q: %w", rootDir, err)
	}
	return rootfsPluginPath, nil
}

// copyExecutable copia src in dst passando da un file temporaneo nella stessa
// directory, poi rinominato su dst.
//
// Il rootfs è scrivibile dal plugin che ci ha girato prima: se avesse lasciato
// un link simbolico al posto di /plugin.bin, aprire dst con O_TRUNC (come si
// faceva) seguirebbe il link e lo scanner, che qui gira come root, scriverebbe
// il binario su un file qualsiasi dell'host. Il temporaneo invece lo creiamo
// noi con O_EXCL|O_NOFOLLOW, e rename sostituisce il link senza seguirlo.
// Il rename evita anche "text file busy" se una versione precedente del plugin
// è ancora in esecuzione: il vecchio inode resta a chi lo sta usando.
func copyExecutable(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, tmp, err := createExclusive(filepath.Dir(dst), "."+filepath.Base(dst)+".tmp-")
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmp)
		}
	}()

	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	// Chmod sul descrittore e non sul percorso: è il file che abbiamo creato.
	if err := out.Chmod(0o755); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}
	committed = true
	return nil
}

// createExclusive crea un file nuovo in dir, con nome casuale, senza seguire
// link simbolici e fallendo se il percorso esiste già. Ritorna il file aperto
// in scrittura e il suo percorso.
func createExclusive(dir, prefix string) (*os.File, string, error) {
	for range 10 {
		var rnd [8]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return nil, "", err
		}
		path := filepath.Join(dir, prefix+hex.EncodeToString(rnd[:]))
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|oNoFollow, 0o700)
		if err == nil {
			return f, path, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, "", err
		}
	}
	return nil, "", fmt.Errorf("impossibile creare un file temporaneo in %q", dir)
}

// MissingRequirements ritorna i comandi dichiarati in requires che non sono
// presenti nel rootfs. Con rootDir vuoto ogni requisito è considerato mancante:
// un plugin che dichiara dipendenze di sistema deve avere un rootfs che le
// contenga, altrimenti finirebbe per usare i binari dell'host, che è
// esattamente ciò che l'isolamento deve impedire.
func MissingRequirements(rootDir string, requires []string) []string {
	var missing []string
	for _, req := range requires {
		req = strings.TrimSpace(req)
		if req == "" {
			continue
		}
		if !requirementSatisfied(rootDir, req) {
			missing = append(missing, req)
		}
	}
	return missing
}

func requirementSatisfied(rootDir, req string) bool {
	if rootDir == "" {
		return false
	}
	// Un requisito indicato come percorso assoluto si cerca così com'è dentro
	// il rootfs; altrimenti si cerca nelle directory di PATH abituali.
	if strings.HasPrefix(req, "/") {
		return isExecutable(filepath.Join(rootDir, filepath.Clean(req)))
	}
	// Un requisito non deve poter risalire l'albero.
	if strings.Contains(req, "..") || strings.ContainsRune(req, filepath.Separator) {
		return false
	}
	for _, dir := range pathDirs {
		if isExecutable(filepath.Join(rootDir, dir, req)) {
			return true
		}
	}
	return false
}

func isExecutable(path string) bool {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return false
	}
	return info.Mode()&0o111 != 0
}
