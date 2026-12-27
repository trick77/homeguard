package behaviour

import "time"

// Settings is what the owner chose.
// Table: setting
type Settings struct {
	Sensitivity Level
	DigestHour  int  // local, 0 to 23
	RDAP        bool // ask the registries how old suspicious domains are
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
