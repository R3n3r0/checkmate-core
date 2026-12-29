package filter_helper

import (
	"strings"

	"gorm.io/gorm/schema"
)

// quoteColumn returns a "table"."column" identifier quoted for the dialect in
// use: backticks on MySQL and SQLite, double quotes on PostgreSQL.
func (f *FilterService) quoteColumn(table, column string) string {
	return f.quoteIdent(table) + "." + f.quoteIdent(column)
}

// likeOperand returns the quoted column as an operand of LIKE. PostgreSQL has
// no LIKE operator for non-text types (a searchable integer column fails with
// "operator does not exist: bigint ~~ unknown"), so there the column is cast
// to text; MySQL and SQLite convert implicitly.
func (f *FilterService) likeOperand(sch *schema.Schema, table, column string) string {
	quoted := f.quoteColumn(table, column)
	if f.db.Dialector.Name() != "postgres" {
		return quoted
	}
	if sch != nil {
		if field := sch.LookUpField(column); field != nil && field.DataType == schema.String {
			return quoted
		}
	}
	return "CAST(" + quoted + " AS TEXT)"
}

// quoteIdent quotes a single identifier through the GORM dialector.
func (f *FilterService) quoteIdent(name string) string {
	var b strings.Builder
	f.db.Dialector.QuoteTo(&b, name)
	return b.String()
}

// qualify returns the quoted "table"."column", or the bare column when no table
// is known.
func (f *FilterService) qualify(table, column string) string {
	if table == "" {
		return column
	}
	return f.quoteColumn(table, column)
}
