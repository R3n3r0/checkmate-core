package filter_helper

import (
	"fmt"
	"reflect"
	"strings"

	"gorm.io/gorm"
	"gorm.io/gorm/schema"
)

// addRelationJoins adds the JOIN clauses required to reach the table referenced
// by rel and returns the related table name. Join clauses are added only once
// per relation (tracked through joined) so that filtering on several columns of
// the same relation does not produce duplicate joins. It supports belongs-to,
// has-one, has-many and many2many relations and derives every table, column and
// foreign key from the parsed GORM schema (so irregular pluralization and
// custom keys are handled correctly).
func (f *FilterService) addRelationJoins(query *gorm.DB, rel *schema.Relationship, joined map[string]bool) (*gorm.DB, string) {
	relatedTable := rel.FieldSchema.Table
	if joined[rel.Name] {
		return query, relatedTable
	}

	condition := func(ref *schema.Reference) string {
		return fmt.Sprintf("%s = %s",
			f.quoteColumn(ref.ForeignKey.Schema.Table, ref.ForeignKey.DBName),
			f.quoteColumn(ref.PrimaryKey.Schema.Table, ref.PrimaryKey.DBName),
		)
	}

	if rel.JoinTable != nil {
		// many2many: join the intermediate table first, then the related table.
		joinTable := rel.JoinTable.Table
		var ownConds, relatedConds []string
		for _, ref := range rel.References {
			if ref.OwnPrimaryKey {
				ownConds = append(ownConds, condition(ref))
			} else {
				relatedConds = append(relatedConds, condition(ref))
			}
		}
		query = query.
			Joins(fmt.Sprintf("JOIN %s ON %s", f.quoteIdent(joinTable), strings.Join(ownConds, " AND "))).
			Joins(fmt.Sprintf("JOIN %s ON %s", f.quoteIdent(relatedTable), strings.Join(relatedConds, " AND ")))
	} else {
		var conds []string
		for _, ref := range rel.References {
			conds = append(conds, condition(ref))
		}
		query = query.Joins(fmt.Sprintf("JOIN %s ON %s", f.quoteIdent(relatedTable), strings.Join(conds, " AND ")))
	}

	joined[rel.Name] = true
	return query, relatedTable
}

// applyCondition applies a single condition on the already-resolved db column of
// the given table.
func (f *FilterService) applyCondition(query *gorm.DB, sch *schema.Schema, filterType FilterType, table, dbColumn string, value interface{}) *gorm.DB {
	columnName := f.quoteColumn(table, dbColumn)
	switch filterType {
	case LIKE:
		query = query.Where(f.likeOperand(sch, table, dbColumn)+" LIKE ?", "%"+toString(value)+"%")
	case ILIKE:
		query = query.Where("LOWER("+f.likeOperand(sch, table, dbColumn)+") LIKE ?", "%"+strings.ToLower(toString(value))+"%")
	case EXACT:
		query = query.Where(columnName+" = ?", value)
	case GT:
		query = query.Where(columnName+" >= ?", value)
	case LT:
		query = query.Where(columnName+" <= ?", value)
	case IN:
		query = query.Where(columnName+" IN (?)", value)
	case NOTIN:
		query = query.Where(columnName+" NOT IN (?)", value)
	case ISNULL:
		query = query.Where(columnName + " IS NULL")
	case NOTNULL:
		query = query.Where(columnName + " IS NOT NULL")
	case BETWEEN:
		if lo, hi, ok := pair(value); ok {
			query = query.Where(columnName+" BETWEEN ? AND ?", lo, hi)
		}
	default:
		// Unsupported filter type for this field: ignore it.
	}
	return query
}

// toString best-effort converts a value to a string for LIKE patterns.
func toString(value interface{}) string {
	if s, ok := value.(string); ok {
		return s
	}
	return fmt.Sprintf("%v", value)
}

// pair returns the first two elements of a slice/array value, used by BETWEEN.
func pair(value interface{}) (interface{}, interface{}, bool) {
	v := reflect.ValueOf(value)
	if (v.Kind() == reflect.Slice || v.Kind() == reflect.Array) && v.Len() >= 2 {
		return v.Index(0).Interface(), v.Index(1).Interface(), true
	}
	return nil, nil, false
}

// checkEmpty reports whether value should be ignored by the filter. The decision
// is driven by kind, which is the Kind of the filter struct field (not of the
// dereferenced value):
//
//   - pointer fields are empty only when nil, so a pointer to a zero value
//     (e.g. *bool pointing to false) is still applied;
//   - slices, arrays and maps are empty when they have no elements;
//   - every other kind (including non-pointer structs such as time.Time) is
//     empty when it holds its zero value.
func (f *FilterService) checkEmpty(value interface{}, kind reflect.Kind) bool {
	if kind == reflect.Ptr {
		return value == nil
	}
	if value == nil {
		return true
	}
	v := reflect.ValueOf(value)
	switch v.Kind() {
	case reflect.Slice, reflect.Array, reflect.Map:
		return v.Len() == 0
	default:
		return v.IsZero()
	}
}
