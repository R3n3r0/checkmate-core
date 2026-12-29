package filter_helper

// FilterType enumerates the kind of condition that can be applied to a field.
type FilterType int

const (
	LIKE     FilterType = iota // LIKE '%value%'
	EXACT                      // column = value
	GT                         // column >= value
	LT                         // column <= value
	SORTED                     // column used for ordering (ORDER BY)
	SORTEDBY                   // ordering direction (asc/desc)
	SEARCH                     // full text search marker
	IN                         // column IN (values)
	ILIKE                      // case-insensitive LIKE
	NOTIN                      // column NOT IN (values)
	ISNULL                     // column IS NULL
	NOTNULL                    // column IS NOT NULL
	BETWEEN                    // column BETWEEN values[0] AND values[1]
)

// filterTypeMap maps the value of the `filter` struct tag to a FilterType. Both
// the historical numeric values and human readable aliases are accepted.
var filterTypeMap = map[string]FilterType{
	// numeric (kept for backward compatibility)
	"0":  LIKE,
	"1":  EXACT,
	"2":  GT,
	"3":  LT,
	"4":  SORTED,
	"5":  SORTEDBY,
	"6":  SEARCH,
	"7":  IN,
	"8":  ILIKE,
	"9":  NOTIN,
	"10": ISNULL,
	"11": NOTNULL,
	"12": BETWEEN,
	// readable aliases
	"like":    LIKE,
	"eq":      EXACT,
	"exact":   EXACT,
	"gte":     GT,
	"ge":      GT,
	"lte":     LT,
	"le":      LT,
	"sort":    SORTED,
	"order":   SORTEDBY,
	"search":  SEARCH,
	"in":      IN,
	"ilike":   ILIKE,
	"notin":   NOTIN,
	"isnull":  ISNULL,
	"notnull": NOTNULL,
	"between": BETWEEN,
}
