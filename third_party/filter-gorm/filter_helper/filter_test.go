package filter_helper

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// dbCounter gives every test an isolated in memory database.
var dbCounter int64

// --- Test models -----------------------------------------------------------

type Permission struct {
	gorm.Model
	Name string
}

type Group struct {
	gorm.Model
	Name         string
	PermissionID uint
	Permission   Permission `gorm:"foreignKey:PermissionID"`
}

type Post struct {
	gorm.Model
	Title  string
	UserID uint
}

type User struct {
	gorm.Model
	Name     string
	Active   bool
	Nickname *string
	Groups   []Group `gorm:"many2many:user_groups;"`
	Posts    []Post  // has many
}

// --- Test filters ----------------------------------------------------------

type BaseIDFilter struct {
	ID uint `json:"id" filter:"1"`
}

type BaseNameFilter struct {
	BaseIDFilter
	Name string `json:"name" filter:"1" searchable:"1"`
}

type UserFilter struct {
	BaseNameFilter
	Active      *bool      `json:"active" filter:"1"`
	CreatedFrom *time.Time `json:"created_from" filter:"2" column:"created_at"`
	CreatedTo   *time.Time `json:"created_to" filter:"3" column:"created_at"`
	Groups      []uint     `json:"groups" filter:"7" field_filter:"id"`
	Posts       string     `json:"posts" filter:"0" field_filter:"title"` // has many relation
	SortBy      string     `json:"sort_by" filter:"4"`
	SortOrder   string     `json:"sort_order" filter:"5"`
	Page        int        `json:"page"`
	Size        int        `json:"size"`
	Search      string     `json:"search"`
}

type GroupFilter struct {
	BaseNameFilter
	Permission string `json:"permission" filter:"0" field_filter:"name"`
	SortBy     string `json:"sort_by" filter:"4"`
	SortOrder  string `json:"sort_order" filter:"5"`
	Page       int    `json:"page"`
	Size       int    `json:"size"`
	Search     string `json:"search"`
}

// setupDB creates an in memory database seeded with deterministic data.
func setupDB(t testing.TB) (*gorm.DB, FilterService) {
	t.Helper()

	dsn := fmt.Sprintf("file:filter_test_%d?mode=memory&cache=shared", atomic.AddInt64(&dbCounter, 1))
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	// Keep a single connection so the named in memory database stays alive for
	// the whole test and is not shared with other tests.
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("db handle: %v", err)
	}
	sqlDB.SetMaxOpenConns(1)
	t.Cleanup(func() { sqlDB.Close() })
	if err := db.AutoMigrate(&User{}, &Group{}, &Permission{}, &Post{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	permissions := []Permission{
		{Name: "read"},
		{Name: "write"},
		{Name: "delete"},
	}
	groups := []Group{
		{Name: "admins", Permission: permissions[0]},
		{Name: "editors", Permission: permissions[1]},
		{Name: "guests", Permission: permissions[2]},
	}
	if err := db.Create(&groups).Error; err != nil {
		t.Fatalf("seed groups: %v", err)
	}

	nickname := "ally"
	users := []User{
		{Name: "alice", Active: true, Nickname: &nickname, Groups: []Group{groups[0], groups[1]}, Posts: []Post{{Title: "hello world"}, {Title: "draft"}}},
		{Name: "bob", Active: false, Groups: []Group{groups[1]}},
		{Name: "carol", Active: false, Groups: []Group{groups[2]}, Posts: []Post{{Title: "carol world"}}},
	}
	for i := range users {
		if err := db.Create(&users[i]).Error; err != nil {
			t.Fatalf("seed users: %v", err)
		}
	}

	return db, NewFilterService(db)
}

func names(users []User) []string {
	out := make([]string, 0, len(users))
	for _, u := range users {
		out = append(out, u.Name)
	}
	return out
}

func groupNames(groups []Group) []string {
	out := make([]string, 0, len(groups))
	for _, g := range groups {
		out = append(out, g.Name)
	}
	return out
}
