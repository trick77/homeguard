package llm

// cached is a verdict given before.
// Table: verdict
type cached struct {
	kind, subject, deviceKind string
	verdict                   string
	created                   int64 // unix ms
}

// usage is what the models used on a day, both together.
// Table: model_usage
type usage struct {
	day           int64 // local, yyyymmdd
	calls, tokens int64
}
