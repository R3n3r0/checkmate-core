package model

import (
	"time"

	"gorm.io/gorm"
)

// PluginTrust è il livello di fiducia di un plugin installato. Governa quale
// runtime è ammesso: solo i plugin "trusted" possono girare in-process come .so;
// i plugin "untrusted" (installati a runtime da terze parti) devono girare
// isolati come subprocess.
type PluginTrust string

const (
	TrustTrusted   PluginTrust = "trusted"
	TrustUntrusted PluginTrust = "untrusted"
)

// InstalledPlugin è un plugin registrato in modo persistente. Il database è la
// fonte di verità: all'avvio l'host ricarica nel registry tutti gli
// InstalledPlugin abilitati.
type InstalledPlugin struct {
	gorm.Model
	// EntryID è l'ID nel registry, "<nome>@<runtime>", univoco.
	EntryID      string      `gorm:"type:varchar(200);uniqueIndex;not null"`
	Name         string      `gorm:"type:varchar(150);index;not null"`
	Version      string      `gorm:"type:varchar(50)"`
	Runtime      string      `gorm:"type:varchar(20);not null"` // so | subprocess
	Trust        PluginTrust `gorm:"type:varchar(20);not null"`
	Path         string      `gorm:"type:varchar(500);not null"` // percorso del binario su disco
	Checksum     string      `gorm:"type:varchar(64)"`           // sha256 del binario
	APIVersion   int         `gorm:"not null"`
	ManifestJSON string      // manifest in cache per la GUI
	Enabled      bool        `gorm:"not null;default:true"`

	// RootFS è il nome della directory, dentro PLUGIN_DEPS_DIR, che contiene le
	// dipendenze di sistema del plugin. Quando è valorizzata il plugin viene
	// eseguito in chroot lì dentro, con namespace propri: le sue dipendenze
	// stanno nel rootfs e non sull'host. Vuota = nessun rootfs.
	RootFS string `gorm:"type:varchar(200)"`

	// Firma ed25519 del binario (base64) e id della chiave fidata che l'ha
	// verificata. Signed indica se la firma è stata verificata all'installazione.
	Signature   string
	SignerKeyID string `gorm:"type:varchar(32)"`
	Signed      bool   `gorm:"not null;default:false"`

	// StorageObject è il nome dell'oggetto nel file service (locale o S3) per i
	// plugin compilati da repository: Path ne è solo la copia locale eseguita.
	// Serve a rimuovere il binario dallo storage alla disinstallazione.
	// Vuoto per gli altri plugin.
	StorageObject string `gorm:"type:varchar(255);index"`

	// Capability Linux (pluginhost/capability.go). CapabilitiesRequested è
	// l'elenco (JSON) che il manifest dichiara, letto all'installazione;
	// CapabilitiesGranted quello che l'amministratore ha concesso, con chi e
	// quando. La concessione vale per il binario con CapabilitiesChecksum:
	// un binario diverso (reinstallazione, file sostituito) riparte senza.
	CapabilitiesRequested string `gorm:"type:varchar(500)"`
	CapabilitiesGranted   string `gorm:"type:varchar(500)"`
	CapabilitiesGrantedBy string `gorm:"type:varchar(320)"`
	CapabilitiesGrantedAt *time.Time
	CapabilitiesChecksum  string `gorm:"type:varchar(64)"`
}
