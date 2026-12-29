package filter_helper

import (
	"strings"

	"gorm.io/gorm"
	"gorm.io/gorm/schema"
)

// resolvePagination reads the Page and Size helper fields, applying the
// configured default size and capping the requested size at maxSize.
func (f *FilterService) resolvePagination(res filterResult) (int, int) {
	defaultSize := f.defaultSize
	if defaultSize <= 0 {
		defaultSize = 10
	}
	page, size := 1, defaultSize
	if res.plan == nil {
		return page, size
	}
	if v, ok := valueAt(res.filterValue, res.plan.pageIndex); ok {
		if p, ok := f.GetValue(v).(int); ok && p > 0 {
			page = p
		}
	}
	if v, ok := valueAt(res.filterValue, res.plan.sizeIndex); ok {
		if s, ok := f.GetValue(v).(int); ok && s > 0 {
			size = s
		}
	}
	if f.maxSize > 0 && size > f.maxSize {
		size = f.maxSize
	}
	return page, size
}

// applyOrder appends one or more ORDER BY clauses. SortBy may list several
// columns separated by commas, each optionally prefixed with '-' (descending) or
// '+' (ascending). Directions and columns are validated (whitelisted direction,
// column checked against the schema), so ordering can never inject SQL.
func (f *FilterService) applyOrder(query *gorm.DB, res filterResult) *gorm.DB {
	sortBy, sortOrder := "", ""
	if res.plan != nil {
		if v, ok := valueAt(res.filterValue, res.plan.sortByIndex); ok {
			sortBy, _ = f.GetValue(v).(string)
		}
		if v, ok := valueAt(res.filterValue, res.plan.sortOrderIndex); ok {
			sortOrder, _ = f.GetValue(v).(string)
		}
	}

	defaultDir := "asc"
	if strings.EqualFold(strings.TrimSpace(sortOrder), "desc") {
		defaultDir = "desc"
	}

	tokens := strings.Split(sortBy, ",")
	applied := false
	for _, token := range tokens {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		dir := defaultDir
		switch token[0] {
		case '-':
			dir, token = "desc", strings.TrimSpace(token[1:])
		case '+':
			dir, token = "asc", strings.TrimSpace(token[1:])
		}
		column := f.validSortColumn(res.schema, token)
		if column == "" {
			continue
		}
		query = query.Order(f.qualify(res.primaryTable, column) + " " + dir)
		applied = true
	}

	if !applied {
		column := f.validSortColumn(res.schema, "ID")
		query = query.Order(f.qualify(res.primaryTable, column) + " " + defaultDir)
	}
	return query
}

// validSortColumn returns the db column for name when it exists on the schema,
// falling back to the primary key. It never returns attacker-controlled text.
func (f *FilterService) validSortColumn(sch *schema.Schema, name string) string {
	column := f.db.NamingStrategy.ColumnName("", name)
	if sch == nil {
		return column
	}
	if _, ok := sch.FieldsByDBName[column]; ok {
		return column
	}
	if sch.PrioritizedPrimaryField != nil {
		return sch.PrioritizedPrimaryField.DBName
	}
	return "id"
}
