package stats

// NameCount is how often a name was asked for, the rows of kind name added up.
// Table: stat_hour
type NameCount struct {
	Name  string
	Count int64
}
