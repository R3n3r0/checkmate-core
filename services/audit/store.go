// Package audit salva e legge l'audit log delle richieste che modificano lo
// stato del server.
package audit

import (
	"fmt"
	"os"
	"strconv"
	"sync/atomic"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"gorm.io/gorm"
)

// Limiti della lista.
const (
	DefaultPageSize = 50
	MaxPageSize     = 500
)

// DefaultMaxEvents è quanti eventi si tengono di default (AUDIT_MAX_EVENTS).
// Con il server esposto, chiunque può generare eventi con richieste rifiutate:
// senza un tetto la tabella crescerebbe quanto vuole chi le manda.
const DefaultMaxEvents = 100000

// pruneEvery è ogni quanti eventi salvati si potano i più vecchi.
const pruneEvery = 500

// Store legge e scrive gli AuditEvent.
type Store struct {
	db        *gorm.DB
	maxEvents int
	written   atomic.Int64
}

func NewStore(db *gorm.DB) *Store {
	maxEvents := DefaultMaxEvents
	if v, err := strconv.Atoi(os.Getenv("AUDIT_MAX_EVENTS")); err == nil && v > 0 {
		maxEvents = v
	}
	return &Store{db: db, maxEvents: maxEvents}
}

// Record salva un evento. È pensata per il middleware: un errore viene solo
// registrato nel log, perché la richiesta è già stata servita.
func (s *Store) Record(e model.AuditEvent) {
	if err := s.db.Create(&e).Error; err != nil {
		logger.LogErrorWithLine(err, fmt.Sprintf("audit: salvataggio di %s %s", e.Method, e.Path))
		return
	}
	if s.written.Add(1)%pruneEvery == 0 {
		s.prune(e.ID)
	}
}

// prune tiene solo gli ultimi maxEvents eventi. Gli id crescono con
// l'inserimento, quindi basta tagliare sotto lastID-maxEvents.
func (s *Store) prune(lastID uint) {
	if int(lastID) <= s.maxEvents {
		return
	}
	cut := lastID - uint(s.maxEvents)
	if err := s.db.Where("id <= ?", cut).Delete(&model.AuditEvent{}).Error; err != nil {
		logger.LogErrorWithLine(err, "audit: potatura degli eventi vecchi")
	}
}

// List ritorna una pagina dell'audit log, dal più recente. page parte da 1.
func (s *Store) List(page, size int) (dto.AuditPage, error) {
	if size <= 0 {
		size = DefaultPageSize
	}
	size = min(size, MaxPageSize)
	page = max(page, 1)

	out := dto.AuditPage{Items: []dto.AuditEventDTO{}}
	if err := s.db.Model(&model.AuditEvent{}).Count(&out.Total).Error; err != nil {
		return out, err
	}
	var rows []model.AuditEvent
	if err := s.db.Order("id desc").Limit(size).Offset((page - 1) * size).Find(&rows).Error; err != nil {
		return out, err
	}
	for _, r := range rows {
		out.Items = append(out.Items, dto.AuditEventDTO{
			ID: r.ID, At: r.At, Method: r.Method, Path: r.Path, Status: r.Status,
			Role: r.Role, User: r.Actor, RemoteAddr: r.RemoteAddr, TargetID: r.TargetID,
		})
	}
	return out, nil
}
