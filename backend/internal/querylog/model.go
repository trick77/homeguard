package querylog

// blockedGroup is what the lists' blocks of one name for one device by one rule have in common.
// Table: query
type blockedGroup struct {
	device     *int64 // nil: not known
	name, rule string
}

// blockedCount is how many queries of a group were counted alike.
// Table: query
type blockedCount struct {
	slot   int64
	result string
	cached bool
	list   int64
	n      int64
}
