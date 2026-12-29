package filter_helper

import "testing"

func TestExactMatchOnEmbeddedField(t *testing.T) {
	_, fs := setupDB(t)

	var users []User
	err := fs.CreateFilter(UserFilter{
		BaseNameFilter: BaseNameFilter{Name: "alice"},
	}, &User{}).Find(&users).Error
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	if len(users) != 1 || users[0].Name != "alice" {
		t.Fatalf("expected only alice, got %+v", names(users))
	}
}

// TestSearchOnEmbeddedField guards the fix that makes full text search work for
// searchable fields declared in embedded (base) filters.
func TestSearchOnEmbeddedField(t *testing.T) {
	_, fs := setupDB(t)

	var users []User
	err := fs.CreateFilter(UserFilter{Search: "a"}, &User{}).Find(&users).Error
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	// "alice" and "carol" both contain an "a".
	if len(users) != 2 {
		t.Fatalf("expected 2 users matching search, got %v", names(users))
	}
}

func TestInFilterOnRelation(t *testing.T) {
	db, fs := setupDB(t)

	var editors Group
	if err := db.Where("name = ?", "editors").First(&editors).Error; err != nil {
		t.Fatalf("lookup group: %v", err)
	}

	var users []User
	err := fs.CreateFilter(UserFilter{Groups: []uint{editors.ID}}, &User{}).
		Find(&users).Error
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	if len(users) != 2 {
		t.Fatalf("expected 2 users in editors group, got %v", names(users))
	}
}

func TestLikeFilterOnRelation(t *testing.T) {
	db, fs := setupDB(t)

	var groups []Group
	err := fs.CreateFilter(GroupFilter{Permission: "wr"}, &Group{}).
		Find(&groups).Error
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	_ = db
	if len(groups) != 1 || groups[0].Name != "editors" {
		t.Fatalf("expected only editors, got %v", groupNames(groups))
	}
}

// TestHasManyRelation guards correct join generation for has-many relations
// (foreign key on the related table), which the string based implementation got
// wrong.
func TestHasManyRelation(t *testing.T) {
	_, fs := setupDB(t)

	var users []User
	err := fs.CreateFilter(UserFilter{Posts: "world"}, &User{}).Find(&users).Error
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	// alice ("hello world") and carol ("carol world") have matching posts.
	if len(users) != 2 {
		t.Fatalf("expected 2 users with matching posts, got %v", names(users))
	}
}
