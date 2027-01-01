package behaviour

import "time"

// Settings is what the owner chose.
// Table: setting
type Settings struct {
	Sensitivity   Level
	DigestHour    int  // local, 0 to 23
	RDAP          bool // ask the registries how old suspicious domains are
	WeeklySummary bool // tell of the last week on Mondays
}

// signal is one thing that stood out, as the engine passes it on.
// Table: signal
type signal struct {
	id, deviceID  int64
	kind, subject string
	detail        string // JSON, see detail
	state         string
	count         int   // 1: new
	first, last   int64 // unix ms
	counted       bool  // false: waits for its verdict
	damped        bool  // rated harmless, never adds up to anything
}

// ExplainSignal is one signal behind an incident.
// Table: signal
type ExplainSignal struct {
	Kind, Subject string
	Verdict       string // "" while it has none
}

// SummaryFacts are the figures of one week, counted from several tables, stored as JSON and served as they are. Those
// of the query log lack what it dropped, the others are exact.
// Table: -
type SummaryFacts struct {
	Queries           int64 `json:"queries"`
	Blocked           int64 `json:"blocked"` // without being a threat
	ThreatBlocked     int64 `json:"threatBlocked"`
	IncidentsOpened   int64 `json:"incidentsOpened"`
	IncidentsResolved int64 `json:"incidentsResolved"`
	Signals           int64 `json:"signals"`
	DampedSignals     int64 `json:"dampedSignals"` // of Signals
	NewDevices        int64 `json:"newDevices"`
}

// digestSignal is an open signal, or one of an open incident, that no message told of yet.
// Table: signal
type digestSignal struct {
	signal
	device     string // plain, never empty
	muted      bool
	youngKnown bool      // a young_destination signal says so already
	registered time.Time // of the domain, zero when unknown
}

// learningRow is how far a device's profile is, as stored.
// Table: device
type learningRow struct {
	learned    *int64 // unix ms, nil while learning
	activeDays int
	lastDay    *int // yyyymmdd, nil before the first one
}

// normalKey is what raises no signal on a device.
// Table: normal
type normalKey struct {
	kind, subject string
}

// known is one domain of a device's profile.
// Table: device_domain
type known struct {
	first, last int64 // unix ms
	added       int   // queries not written yet
}

// peak is the most distinct domains a device asked for within DomainBurstWindow during one hour.
// Table: device_peak
type peak struct {
	hour    int64 // its start, unix ms
	domains int
}

// logPlace is a place in the query log, read in the order of time.
// Table: query
type logPlace struct {
	ts, id int64 // ts in unix ms
}

// registration is what a registry said about a domain.
// Table: domain_age
type registration struct {
	at    time.Time
	known bool
}
