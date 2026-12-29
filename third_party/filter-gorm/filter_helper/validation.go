package filter_helper

import (
	"errors"
	"fmt"
	"reflect"

	"gorm.io/gorm/schema"
)

// Validate checks a filter against a model and reports every misconfiguration:
// unknown `filter` tag values, `field_filter` on a non-relation field, and
// columns (including searchable and related ones) that do not exist on the
// schema. It returns nil when the filter is fully consistent with the model,
// which makes it ideal as a fail-fast check at startup or in tests.
func (f *FilterService) Validate(filter interface{}, model interface{}) error {
	sch, err := f.parseSchema(model)
	if err != nil {
		return fmt.Errorf("filter_helper: cannot parse model schema: %w", err)
	}
	var errs []error
	f.validateStruct(reflect.TypeOf(f.toStruct(filter)), sch, &errs)
	return errors.Join(errs...)
}

func (f *FilterService) validateStruct(t reflect.Type, sch *schema.Schema, errs *[]error) {
	if t == nil {
		return
	}
	if t.Kind() == reflect.Ptr {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return
	}
	for i := 0; i < t.NumField(); i++ {
		field := t.Field(i)
		if field.Anonymous {
			f.validateStruct(field.Type, sch, errs)
			continue
		}
		if helperNames[field.Name] {
			continue
		}

		if field.Tag.Get("searchable") == "1" {
			column := f.db.NamingStrategy.ColumnName("", field.Name)
			if _, ok := sch.FieldsByDBName[column]; !ok {
				*errs = append(*errs, fmt.Errorf("filter_helper: searchable field %q targets unknown column %q on %s", field.Name, column, sch.Table))
			}
		}

		tag := field.Tag.Get("filter")
		if tag == "" {
			continue
		}
		filterType, known := filterTypeMap[tag]
		if !known {
			*errs = append(*errs, fmt.Errorf("filter_helper: field %q has unknown filter tag %q", field.Name, tag))
			continue
		}
		if filterType == SORTED || filterType == SORTEDBY {
			continue
		}

		if relColumn := field.Tag.Get("field_filter"); relColumn != "" {
			rel, ok := sch.Relationships.Relations[field.Name]
			if !ok {
				*errs = append(*errs, fmt.Errorf("filter_helper: field %q has field_filter but %s has no relation %q", field.Name, sch.Name, field.Name))
				continue
			}
			column := f.db.NamingStrategy.ColumnName("", relColumn)
			if _, ok := rel.FieldSchema.FieldsByDBName[column]; !ok {
				*errs = append(*errs, fmt.Errorf("filter_helper: relation %q targets unknown column %q on %s", field.Name, column, rel.FieldSchema.Table))
			}
			continue
		}

		column := field.Tag.Get("column")
		if column == "" {
			column = field.Name
		}
		column = f.db.NamingStrategy.ColumnName("", column)
		if _, ok := sch.FieldsByDBName[column]; !ok {
			*errs = append(*errs, fmt.Errorf("filter_helper: field %q targets unknown column %q on %s", field.Name, column, sch.Table))
		}
	}
}
