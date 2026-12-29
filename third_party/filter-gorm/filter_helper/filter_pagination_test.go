package filter_helper

import (
	"testing"
	"time"
)

func TestPaginationAndSorting(t *testing.T) {
	_, fs := setupDB(t)

	query, page, size := fs.CreateFilterPagination(UserFilter{
		Size:      2,
		Page:      1,
		SortBy:    "name",
		SortOrder: "desc",
	}, &User{})
	if page != 1 || size != 2 {
		t.Fatalf("expected page 1 size 2, got page %d size %d", page, size)
	}

	var users []User
	if err := query.Find(&users).Error; err != nil {
		t.Fatalf("query: %v", err)
	}
	if len(users) != 2 {
		t.Fatalf("expected 2 users on first page, got %d", len(users))
	}
	// Descending by name: carol, bob, alice -> first page is carol, bob.
	if users[0].Name != "carol" || users[1].Name != "bob" {
		t.Fatalf("unexpected ordering: %v", names(users))
	}
}

func TestEmptyFilterReturnsAll(t *testing.T) {
	_, fs := setupDB(t)

	var users []User
	if err := fs.CreateFilter(UserFilter{}, &User{}).Find(&users).Error; err != nil {
		t.Fatalf("query: %v", err)
	}
	if len(users) != 3 {
		t.Fatalf("expected all 3 users, got %d", len(users))
	}
}

// TestPointerToZeroValue verifies that a pointer set to the zero value (false)
// is still applied as a filter, unlike a plain bool.
func TestPointerToZeroValue(t *testing.T) {
	_, fs := setupDB(t)

	inactive := false
	var users []User
	err := fs.CreateFilter(UserFilter{Active: &inactive}, &User{}).Find(&users).Error
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	if len(users) != 2 {
		t.Fatalf("expected 2 inactive users, got %v", names(users))
	}

	active := true
	users = nil
	if err := fs.CreateFilter(UserFilter{Active: &active}, &User{}).Find(&users).Error; err != nil {
		t.Fatalf("query: %v", err)
	}
	if len(users) != 1 || users[0].Name != "alice" {
		t.Fatalf("expected only alice active, got %v", names(users))
	}
}

// TestRangeWithColumnOverride verifies that two filter fields can target the
// same column (a BETWEEN-like range) through the `column` tag.
func TestRangeWithColumnOverride(t *testing.T) {
	_, fs := setupDB(t)

	from := time.Now().Add(-time.Hour)
	to := time.Now().Add(time.Hour)

	var users []User
	err := fs.CreateFilter(UserFilter{CreatedFrom: &from, CreatedTo: &to}, &User{}).
		Find(&users).Error
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	if len(users) != 3 {
		t.Fatalf("expected all 3 users within range, got %d", len(users))
	}

	past := time.Now().Add(-2 * time.Hour)
	users = nil
	if err := fs.CreateFilter(UserFilter{CreatedTo: &past}, &User{}).Find(&users).Error; err != nil {
		t.Fatalf("query: %v", err)
	}
	if len(users) != 0 {
		t.Fatalf("expected no users created before two hours ago, got %d", len(users))
	}
}

func TestCount(t *testing.T) {
	db, fs := setupDB(t)

	total, err := fs.Count(UserFilter{}, &User{})
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if total != 3 {
		t.Fatalf("expected 3 users, got %d", total)
	}

	// Count must not be inflated by the many2many joins: alice belongs to two
	// groups but must be counted once.
	var editors Group
	if err := db.Where("name = ?", "editors").First(&editors).Error; err != nil {
		t.Fatalf("lookup group: %v", err)
	}
	total, err = fs.Count(UserFilter{Groups: []uint{editors.ID}}, &User{})
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if total != 2 {
		t.Fatalf("expected 2 users in editors group, got %d", total)
	}
}

// TestSortOrderInjection ensures a malicious SortOrder cannot inject SQL and is
// safely ignored (falls back to ascending).
func TestSortOrderInjection(t *testing.T) {
	_, fs := setupDB(t)

	var users []User
	err := fs.CreateFilter(UserFilter{
		SortBy:    "name",
		SortOrder: "asc; DROP TABLE users; --",
	}, &User{}).Find(&users).Error
	if err != nil {
		t.Fatalf("query should not error: %v", err)
	}
	if len(users) != 3 {
		t.Fatalf("expected 3 users, got %d", len(users))
	}
	// Ascending order by name: alice, bob, carol.
	if users[0].Name != "alice" || users[2].Name != "carol" {
		t.Fatalf("unexpected ordering: %v", names(users))
	}
}

// TestSortByInjection ensures an unknown/malicious SortBy column falls back to
// the primary key instead of being interpolated into the query.
func TestSortByInjection(t *testing.T) {
	_, fs := setupDB(t)

	var users []User
	err := fs.CreateFilter(UserFilter{
		SortBy: "name; DROP TABLE users",
	}, &User{}).Find(&users).Error
	if err != nil {
		t.Fatalf("query should not error: %v", err)
	}
	if len(users) != 3 {
		t.Fatalf("expected 3 users, got %d", len(users))
	}
}
