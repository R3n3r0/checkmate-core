package filter_helper

import (
	"fmt"
	"reflect"
	"strings"

	"gorm.io/gorm"
	"gorm.io/gorm/schema"
)

// CreateFilterPagination builds a *gorm.DB query for the given model by applying
// every condition described by the filter struct, including full text search,
// ordering and pagination. It returns the query together with the resolved page
// and size, so the caller can reuse them (for example to build a paginated
// response).
func (f *FilterService) CreateFilterPagination(filter interface{}, model interface{}) (*gorm.DB, int, int) {
	res := f.buildConditions(filter, model)
	query := res.query

	page, size := f.resolvePagination(res)
	query = query.Limit(size).Offset((page - 1) * size)
	query = f.applyOrder(query, res)

	return query, page, size
}

// CreateFilter is a convenience wrapper around CreateFilterPagination that
// returns only the query.
func (f *FilterService) CreateFilter(filter interface{}, model interface{}) *gorm.DB {
	query, _, _ := f.CreateFilterPagination(filter, model)
	return query
}

// Count returns the number of records matching the filter, ignoring pagination
// and ordering. When the filter joins related tables, rows are counted by
// distinct primary key so that the joins do not inflate the total.
func (f *FilterService) Count(filter interface{}, model interface{}) (int64, error) {
	res := f.buildConditions(filter, model)
	query := res.query

	if res.schema != nil && res.schema.PrioritizedPrimaryField != nil && res.primaryTable != "" {
		query = query.Distinct(f.quoteColumn(res.primaryTable, res.schema.PrioritizedPrimaryField.DBName))
	}

	var total int64
	if err := query.Count(&total).Error; err != nil {
		return 0, err
	}
	return total, nil
}

// filterResult holds the state produced while turning a filter struct into a
// query, so that pagination, ordering and counting can be applied afterwards.
type filterResult struct {
	query        *gorm.DB
	plan         *filterPlan
	filterValue  reflect.Value
	schema       *schema.Schema
	primaryTable string
}

// buildConditions applies every WHERE condition, relation join and full text
// search described by the filter, without pagination or ordering.
func (f *FilterService) buildConditions(filter interface{}, model interface{}) filterResult {
	filter = f.toStruct(filter)

	res := filterResult{
		query:       f.db.Model(&model),
		filterValue: reflect.ValueOf(filter),
	}
	res.plan = f.planFor(reflect.TypeOf(filter))

	if sch, err := f.parseSchema(model); err == nil {
		res.schema = sch
		res.primaryTable = sch.Table
	}

	joined := map[string]bool{}
	for _, fp := range res.plan.fields {
		fieldValue, ok := valueAt(res.filterValue, fp.index)
		if !ok {
			continue
		}
		value := f.GetValue(fieldValue)
		if f.checkEmpty(value, fp.kind) {
			continue
		}

		if fp.isRelation {
			if res.schema == nil {
				continue
			}
			rel, ok := res.schema.Relationships.Relations[fp.relName]
			if !ok {
				continue
			}
			var relatedTable string
			res.query, relatedTable = f.addRelationJoins(res.query, rel, joined)
			res.query = f.applyCondition(res.query, rel.FieldSchema, fp.filterType, relatedTable, fp.relColumn, value)
			continue
		}
		res.query = f.applyCondition(res.query, res.schema, fp.filterType, res.primaryTable, fp.column, value)
	}

	// Full text search across the searchable columns.
	if res.plan.searchIndex != nil && len(res.plan.searchColumns) > 0 {
		if sv, ok := valueAt(res.filterValue, res.plan.searchIndex); ok {
			if search, _ := f.GetValue(sv).(string); search != "" {
				var conditions []string
				var args []interface{}
				for _, column := range res.plan.searchColumns {
					conditions = append(conditions, f.likeOperand(res.schema, res.primaryTable, column)+" LIKE ?")
					args = append(args, fmt.Sprintf("%%%s%%", search))
				}
				res.query = res.query.Where(strings.Join(conditions, " OR "), args...)
			}
		}
	}

	return res
}
