package filter_helper

import (
	"context"
	"testing"

	"gorm.io/gorm"
)

func TestMaxSize(t *testing.T) {
	db, _ := setupDB(t)
	fs := NewFilterService(db, WithMaxSize(2))

	_, _, size := fs.CreateFilterPagination(UserFilter{Size: 100}, &User{})
	if size != 2 {
		t.Fatalf("expected size capped at 2, got %d", size)
	}
}

func TestGenericRepository(t *testing.T) {
	db, _ := setupDB(t)
	repo := NewRepository[User](db, WithMaxSize(2))

	// List with pagination metadata.
	page, err := repo.List(UserFilter{Size: 2})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if page.Total != 3 || len(page.Items) != 2 || page.Size != 2 || page.TotalPages != 2 {
		t.Fatalf("unexpected page: %+v", page)
	}

	// FindByID with preloads.
	repoP := repo.WithPreloads("Groups")
	alice, err := repoP.FindByID(page.Items[0].ID)
	if err != nil {
		t.Fatalf("find: %v", err)
	}
	if len(alice.Groups) == 0 && alice.Name == "alice" {
		t.Fatalf("expected groups preloaded for alice")
	}

	// Create / Update / Delete.
	dave := User{Name: "dave"}
	if err := repo.Create(&dave); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := repo.Update(dave.ID, User{Name: "david"}); err != nil {
		t.Fatalf("update: %v", err)
	}
	updated, err := repo.FindByID(dave.ID)
	if err != nil || updated.Name != "david" {
		t.Fatalf("update not applied: %+v err=%v", updated, err)
	}
	if err := repo.Delete(dave.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := repo.FindByID(dave.ID); err == nil {
		t.Fatalf("expected record to be deleted")
	}

	total, err := repo.Count(UserFilter{})
	if err != nil || total != 3 {
		t.Fatalf("count after delete = %d err=%v, want 3", total, err)
	}
}

func TestRepositoryContextAndTx(t *testing.T) {
	db, _ := setupDB(t)
	repo := NewRepository[User](db)

	page, err := repo.WithContext(context.Background()).List(UserFilter{})
	if err != nil {
		t.Fatalf("list with context: %v", err)
	}
	if page.Total != 3 {
		t.Fatalf("expected 3 users, got %d", page.Total)
	}

	// A failing transaction must roll back the insert.
	wantErr := gorm.ErrInvalidData
	_ = db.Transaction(func(tx *gorm.DB) error {
		if err := repo.WithTx(tx).Create(&User{Name: "eve"}); err != nil {
			t.Fatalf("create in tx: %v", err)
		}
		return wantErr
	})
	total, _ := repo.Count(UserFilter{})
	if total != 3 {
		t.Fatalf("rolled back tx should leave 3 users, got %d", total)
	}

	// A successful transaction commits.
	if err := db.Transaction(func(tx *gorm.DB) error {
		return repo.WithTx(tx).Create(&User{Name: "frank"})
	}); err != nil {
		t.Fatalf("commit tx: %v", err)
	}
	total, _ = repo.Count(UserFilter{})
	if total != 4 {
		t.Fatalf("committed tx should leave 4 users, got %d", total)
	}
}

func BenchmarkCreateFilter(b *testing.B) {
	_, fs := setupDB(b)
	filter := UserFilter{Groups: []uint{1, 2}, SortBy: "name", SortOrder: "desc", Size: 20}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = fs.CreateFilter(filter, &User{})
	}
}
