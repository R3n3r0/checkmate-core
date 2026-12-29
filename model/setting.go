package model

import "time"

// Setting è un'impostazione del server modificabile dalla console, una riga
// per chiave. Value è JSON, nella forma che decide il servizio che la usa
// (services/settings); i segreti vi stanno solo cifrati.
type Setting struct {
	// Name è la chiave dell'impostazione (la colonna non si chiama "key",
	// parola riservata in MySQL).
	Name  string `gorm:"primaryKey;type:varchar(100)"`
	Value string `gorm:"not null"`
	// UpdatedBy è chi l'ha cambiata l'ultima volta: l'utente SSO o il tipo
	// di token, come nell'audit log.
	UpdatedBy string `gorm:"type:varchar(320)"`
	UpdatedAt time.Time
}
