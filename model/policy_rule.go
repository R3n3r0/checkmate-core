package model

import "time"

// PolicyRule è una regola di policy scritta dalla console
// (docs/DESIGN-POLICY.md §5): si aggiunge a quelle delle variabili
// d'ambiente, che restano in sola lettura. La valida e la tiene in memoria
// services/policystore; nella decisione il suo ID è "db:<ID>".
//
// Le liste sono separate da virgole, come APIKey.Teams: i loro elementi
// (nomi di team, effetti, origini, nomi di variabile, ambiti) non
// contengono mai virgole.
type PolicyRule struct {
	ID          uint   `gorm:"primaryKey"`
	Name        string `gorm:"type:varchar(100);not null"`
	Description string `gorm:"type:varchar(500);not null;default:''"`
	// Team è "*" (i workflow di qualunque team) o il nome di un team.
	Team string `gorm:"type:varchar(64);not null"`
	// ExceptTeams sono i team a cui la regola non si applica.
	ExceptTeams string `gorm:"type:varchar(3300);not null;default:''"`
	// Secrets, Effects e Origins sono le condizioni: la regola si applica
	// quando valgono tutte quelle non vuote, e almeno una non lo è.
	Secrets string `gorm:"type:varchar(3300);not null;default:''"`
	Effects string `gorm:"type:varchar(200);not null;default:''"`
	Origins string `gorm:"type:varchar(200);not null;default:''"`
	// Windows sono le finestre temporali della regola (policy.Finestra, nel
	// testo canonico, al massimo 20), separate da ";": una finestra ha
	// virgole fra i giorni ("sab,dom"). Vuota, la regola vale sempre;
	// altrimenti è una condizione in più, vera quando l'ora della decisione
	// cade in almeno una finestra o, con OutsideWindows, in nessuna. Solo
	// nelle regole "nega" e "approvazione".
	Windows        string `gorm:"type:varchar(2100);not null;default:''"`
	OutsideWindows bool   `gorm:"not null;default:false"`
	// IncludeShared estende la regola ai workflow comuni (team "").
	IncludeShared bool `gorm:"not null;default:false"`
	// Outcome è l'esito della regola: "nega", "approvazione" (il nodo
	// aspetta un'approvazione, services/approvals), o "consenti" per un
	// ambito autorizzato (Targets).
	Outcome string `gorm:"type:varchar(20);not null"`
	// Targets, solo nelle regole "consenti", sono gli ambiti autorizzati
	// del team: nomi esatti, *.dominio, indirizzi e reti (al massimo 256,
	// nella forma di policy.OpzioniPerimetro), separati da virgole. Senza
	// tipo esplicito, come NodeRun.Output: 256 voci non entrano in un
	// varchar, e un TEXT con default non c'è in tutti i database.
	Targets string
	// Enabled senza default nel tag: GORM non scriverebbe un false e
	// metterebbe il default al suo posto.
	Enabled bool `gorm:"not null"`
	// CreatedBy e UpdatedBy sono l'utente SSO o il tipo di token, come
	// nell'audit log.
	CreatedBy string `gorm:"type:varchar(320);not null;default:''"`
	UpdatedBy string `gorm:"type:varchar(320);not null;default:''"`
	CreatedAt time.Time
	UpdatedAt time.Time
}

// PolicyTargetMode è la modalità del controllo dei bersagli per un team
// (docs/DESIGN-POLICY.md §6, passo 6): "off", "registra" o "applica". Il
// team "*" è la modalità dei team senza una riga propria; senza righe il
// controllo è spento ovunque. La tiene in memoria services/policystore,
// con la stessa versione delle regole.
type PolicyTargetMode struct {
	ID uint `gorm:"primaryKey"`
	// Team è "*" o il nome di un team, unico.
	Team string `gorm:"type:varchar(64);not null;uniqueIndex"`
	Mode string `gorm:"type:varchar(20);not null"`
	// UpdatedBy è l'utente SSO o il tipo di token, come nell'audit log.
	UpdatedBy string `gorm:"type:varchar(320);not null;default:''"`
	UpdatedAt time.Time
}
