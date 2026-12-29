package filter_helper

import (
	"testing"
	"time"
)

// AdvancedUserFilter exercises the readable tag aliases and the extra operators.
type AdvancedUserFilter struct {
	NameLike       string      `json:"name_like" filter:"ilike" column:"name"`
	NotIDs         []uint      `json:"not_ids" filter:"notin" column:"id"`
	HasNickname    *bool       `json:"has_nickname" filter:"notnull" column:"nickname"`
	NoNickname     *bool       `json:"no_nickname" filter:"isnull" column:"nickname"`
	CreatedBetween []time.Time `json:"created_between" filter:"between" column:"created_at"`
	SortBy         string      `json:"sort_by" filter:"sort"`
	SortOrder      string      `json:"sort_order" filter:"order"`
	Page           int         `json:"page"`
	Size           int         `json:"size"`
}

func TestILike(t *testing.T) {
	_, fs := setupDB(t)

	var users []User
	if err := fs.CreateFilter(AdvancedUserFilter{NameLike: "ALI"}, &User{}).Find(&users).Error; err != nil {
		t.Fatalf("query: %v", err)
	}
	if len(users) != 1 || users[0].Name != "alice" {
		t.Fatalf("expected case-insensitive match on alice, got %v", names(users))
	}
}

func TestNotIn(t *testing.T) {
	db, fs := setupDB(t)

	var alice User
	if err := db.Where("name = ?", "alice").First(&alice).Error; err != nil {
		t.Fatalf("lookup: %v", err)
	}

	var users []User
	if err := fs.CreateFilter(AdvancedUserFilter{NotIDs: []uint{alice.ID}}, &User{}).Find(&users).Error; err != nil {
		t.Fatalf("query: %v", err)
	}
	if len(users) != 2 {
		t.Fatalf("expected 2 users excluding alice, got %v", names(users))
	}
}

func TestNullOperators(t *testing.T) {
	_, fs := setupDB(t)

	yes := true

	var withNick []User
	if err := fs.CreateFilter(AdvancedUserFilter{HasNickname: &yes}, &User{}).Find(&withNick).Error; err != nil {
		t.Fatalf("query: %v", err)
	}
	if len(withNick) != 1 || withNick[0].Name != "alice" {
		t.Fatalf("notnull: expected only alice, got %v", names(withNick))
	}

	var withoutNick []User
	if err := fs.CreateFilter(AdvancedUserFilter{NoNickname: &yes}, &User{}).Find(&withoutNick).Error; err != nil {
		t.Fatalf("query: %v", err)
	}
	if len(withoutNick) != 2 {
		t.Fatalf("isnull: expected 2 users, got %v", names(withoutNick))
	}
}

func TestBetween(t *testing.T) {
	_, fs := setupDB(t)

	bounds := []time.Time{time.Now().Add(-time.Hour), time.Now().Add(time.Hour)}
	var users []User
	if err := fs.CreateFilter(AdvancedUserFilter{CreatedBetween: bounds}, &User{}).Find(&users).Error; err != nil {
		t.Fatalf("query: %v", err)
	}
	if len(users) != 3 {
		t.Fatalf("expected all 3 users within range, got %d", len(users))
	}

	past := []time.Time{time.Now().Add(-3 * time.Hour), time.Now().Add(-2 * time.Hour)}
	users = nil
	if err := fs.CreateFilter(AdvancedUserFilter{CreatedBetween: past}, &User{}).Find(&users).Error; err != nil {
		t.Fatalf("query: %v", err)
	}
	if len(users) != 0 {
		t.Fatalf("expected no users in past range, got %d", len(users))
	}
}
