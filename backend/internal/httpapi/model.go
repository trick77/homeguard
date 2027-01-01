package httpapi

import (
	"time"

	"github.com/trick77/homeguard/internal/addrinfo"
	"github.com/trick77/homeguard/internal/asnet"
	"github.com/trick77/homeguard/internal/behaviour"
	"github.com/trick77/homeguard/internal/services"
)

// deviceBody is a device as the API lists it.
// Table: device
type deviceBody struct {
	ID            int64        `json:"id"`
	Name          string       `json:"name"`      // "" for none
	Label         string       `json:"label"`     // the name, told apart from another device's; every other name in the API is this
	NameOwner     bool         `json:"nameOwner"` // the owner chose it, no reverse lookup did
	AutoName      string       `json:"autoName"`  // the looked up one the owner's stands for, "" for none
	MAC           string       `json:"mac"`       // the last seen one, "" for unknown
	Vendor        string       `json:"vendor"`    // of the MAC, "" for unknown
	RandomMAC     bool         `json:"randomMac"` // made up by the device, so it has no vendor
	MACs          []deviceMAC  `json:"macs"`      // all of them, the last seen one first
	SameAs        *sameAsBody  `json:"sameAs"`    // null: no suggestion
	Kind          string       `json:"kind"`      // guessed by the model, "" for unknown
	Addresses     []string     `json:"addresses"`
	FirstSeen     time.Time    `json:"firstSeen"`
	LastSeen      time.Time    `json:"lastSeen"`
	Queries       int64        `json:"queries"`
	Blocked       int64        `json:"blocked"`
	OpenIncidents int          `json:"openIncidents"`
	OpenSignals   int          `json:"openSignals"` // those that count
	Learning      learningBody `json:"learning"`
	MutedUntil    *time.Time   `json:"mutedUntil"` // null unless in the future
	Policy        int64        `json:"policy"`     // its id
	FrozenAt      *time.Time   `json:"frozenAt,omitempty"`
	FrozenDomains int          `json:"frozenDomains"` // how many it may ask for while frozen
	// Freeze is why it cannot be frozen now, learning or mac (not visible here), "" when it can. Of a frozen one mac says
	// that nothing is refused here.
	Freeze   string     `json:"freeze"`
	BannedAt *time.Time `json:"bannedAt,omitempty"`
	// MACVisible is whether its MAC is visible here: only then it can be banned, and only then a ban is enforced.
	MACVisible bool `json:"macVisible"`
	// Unenforced are those of its addresses a freeze and a ban miss all the same: only the device says they are its own.
	Unenforced []string `json:"unenforced,omitempty"`
}

// deviceMAC is one MAC of a device.
// Table: device_mac
type deviceMAC struct {
	MAC       string    `json:"mac"`
	FirstSeen time.Time `json:"firstSeen"`
	LastSeen  time.Time `json:"lastSeen"`
	Joined    string    `json:"joined"` // how it came to the device: seen, name or owner
}

// sameAsBody is the device another one may well be. It carries what the UI shows: the list leaves out one not seen for
// long.
// Table: device
type sameAsBody struct {
	ID       int64     `json:"id"`
	Name     string    `json:"name"` // "" for none
	LastSeen time.Time `json:"lastSeen"`
	Why      string    `json:"why"` // name, address or lookups; "" for a suggestion from before it was kept
}

// suggestion is a device that may well be another one, for the overview.
// Table: device
type suggestion struct {
	ID      int64      `json:"id"`
	Name    string     `json:"name"` // "" for none
	Address string     `json:"address"`
	SameAs  sameAsBody `json:"sameAs"`
	// SameAddress is one of the other device's, for want of a name.
	SameAddress string `json:"sameAddress"`
	// Held is whether a merge changes more than the list: one of the two is frozen, banned, muted, in a profile of its own
	// or has something the owner declared normal.
	Held bool `json:"held"`
}

// mergeTarget is a device another one can be merged into.
// Table: device
type mergeTarget struct {
	ID       int64     `json:"id"`
	Name     string    `json:"name"`     // "" for none
	Address  string    `json:"address"`  // the latest one, "" for none
	LastSeen time.Time `json:"lastSeen"` // 1970 for never
	Frozen   bool      `json:"frozen"`
	Banned   bool      `json:"banned"`
}

// frozenDomain is a domain a frozen device may ask for, with everything below it.
// Table: frozen_domain
type frozenDomain struct {
	Domain  string    `json:"domain"`
	Source  string    `json:"source"` // snapshot or owner
	AddedAt time.Time `json:"addedAt"`
}

// policyBody is a policy as the API lists it.
// Table: policy
type policyBody struct {
	ID          int64      `json:"id"`
	Name        string     `json:"name"`
	Default     bool       `json:"default"` // the one of new devices, it cannot be removed
	Allow       []string   `json:"allow"`   // its own domains, on top of those of /rules
	Block       []string   `json:"block"`
	Lists       []int64    `json:"lists"` // ids of the nuisance and allow lists it uses, no others: they count for all
	SafeSearch  bool       `json:"safeSearch"`
	YouTube     string     `json:"youtube"`     // moderate or strict, "" for off
	KeepDNS     bool       `json:"keepDns"`     // refuses the names of other encrypted resolvers
	PausedUntil *time.Time `json:"pausedUntil"` // null: not paused
	Devices     int        `json:"devices"`

	Services          []string          `json:"services"`          // ids of those it blocks, see /services
	FreeTimes         services.Schedule `json:"freeTimes"`         // when it does not, by the server's clock
	ServicesFreeUntil *time.Time        `json:"servicesFreeUntil"` // null: no free time is running
}

// pausedPolicy is a policy whose own pause is running.
// Table: policy
type pausedPolicy struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	PausedUntil time.Time `json:"pausedUntil"`
}

// learningBody is how far a device's profile is.
// Table: device
type learningBody struct {
	State      string     `json:"state"`      // learning or watching
	ActiveDays int        `json:"activeDays"` // on which it asked for something
	LearnedAt  *time.Time `json:"learnedAt"`  // null while learning
}

// signalBody is a signal with its device.
// Table: signal
type signalBody struct {
	ID           int64      `json:"id"`
	DeviceID     int64      `json:"deviceId"`
	DeviceName   string     `json:"deviceName"`
	DeviceIP     string     `json:"deviceIp"`
	Kind         string     `json:"kind"`
	Subject      string     `json:"subject"`     // the domain, "" for nx_burst and domain_burst, an id for bypass and vpn
	SubjectName  string     `json:"subjectName"` // what to show for such an id, "" for the other kinds
	Reason       string     `json:"reason"`
	State        string     `json:"state"`
	Count        int64      `json:"count"`
	FirstSeen    time.Time  `json:"firstSeen"`
	LastSeen     time.Time  `json:"lastSeen"`
	IncidentID   *int64     `json:"incidentId"`   // null unless escalated
	RegisteredAt *time.Time `json:"registeredAt"` // of the domain, null for unknown
	Verdict      *string    `json:"verdict"`      // the model's, null while it has none
	Damped       bool       `json:"damped"`       // rated likely harmless in time: it does not count
}

// summaryBody is what happened in a week.
// Table: summary
type summaryBody struct {
	Week  string                 `json:"week"` // its Monday, YYYY-MM-DD
	Text  string                 `json:"text"` // the model's paragraph, "" without one
	Facts behaviour.SummaryFacts `json:"facts"`
}

// normalBody is what the owner declared normal for a device.
// Table: normal
type normalBody struct {
	ID          int64     `json:"id"`
	DeviceID    int64     `json:"deviceId"`
	DeviceName  string    `json:"deviceName"`
	DeviceIP    string    `json:"deviceIp"`
	Kind        string    `json:"kind"`
	Subject     string    `json:"subject"`
	SubjectName string    `json:"subjectName"` // as of a signal
	CreatedAt   time.Time `json:"createdAt"`
}

// incidentBody is an incident with its device.
// Table: incident
type incidentBody struct {
	ID         int64     `json:"id"`
	Kind       string    `json:"kind"` // list or behaviour, which has no list
	DeviceID   int64     `json:"deviceId"`
	DeviceName string    `json:"deviceName"`
	DeviceIP   string    `json:"deviceIp"`
	Indicator  string    `json:"indicator"`
	ListID     int64     `json:"listId"`
	ListName   string    `json:"listName"` // "" for a removed list
	Class      string    `json:"class"`
	State      string    `json:"state"`
	Count      int64     `json:"count"`
	FirstSeen  time.Time `json:"firstSeen"`
	LastSeen   time.Time `json:"lastSeen"`
	Passed     bool      `json:"passed"` // a pause let a lookup through; never for kind behaviour
	Muted      bool      `json:"muted"`
	Origin     string    `json:"origin"` // lookback or "" for a live hit on a list

	AskedAt *time.Time `json:"askedAt,omitempty"` // when the device last asked, for origin lookback
}

// incidentDetail is an incident with all that belongs to it.
// Table: incident
type incidentDetail struct {
	incidentBody
	Lookups     []lookupEntry  `json:"lookups"`     // [] for kind behaviour
	Signals     []signalBody   `json:"signals"`     // [] for kind list
	Explanation *string        `json:"explanation"` // the model's, null without one and for kind list
	Deliveries  []deliveryBody `json:"deliveries"`
}

// lookupEntry is a query that belongs to an incident.
// Table: query
type lookupEntry struct {
	TS       time.Time `json:"ts"`
	Name     string    `json:"name"`
	Qtype    string    `json:"qtype"`
	Result   string    `json:"result"`
	Cached   bool      `json:"cached"`
	AnswerIP string    `json:"answerIp"`
	Note     string    `json:"note"` // paused, rewritten or ""

	AnswerInfo    *addrinfo.Info `json:"answerInfo"`    // of answerIp, stale or not, null when nothing is stored
	AnswerPublic  bool           `json:"answerPublic"`  // answerIp can be looked up
	AnswerNetwork *asnet.Network `json:"answerNetwork"` // whose answerIp is, null for unknown
}

// deliveryBody is what became of an incident's notification on one channel.
// Table: delivery
type deliveryBody struct {
	Channel  string     `json:"channel"`
	State    string     `json:"state"`
	Attempts int        `json:"attempts"`
	Error    string     `json:"error"`
	At       *time.Time `json:"at"` // null until it was sent
}

// queryBody is one entry of the query log.
// Table: query
type queryBody struct {
	ID         int64     `json:"id"`
	TS         time.Time `json:"ts"`
	DeviceID   int64     `json:"deviceId"` // 0 for unknown
	DeviceName string    `json:"deviceName"`
	ClientIP   string    `json:"clientIp"`
	Name       string    `json:"name"`
	Qtype      string    `json:"qtype"`
	Result     string    `json:"result"`
	Cached     bool      `json:"cached"`
	Rcode      string    `json:"rcode"`
	List       string    `json:"list"`
	Rule       string    `json:"rule"`
	AnswerIP   string    `json:"answerIp"`
	DurationMS int64     `json:"durationMs"`
	Note       string    `json:"note"`              // a Note of package store, "" for none
	Service    string    `json:"service,omitempty"` // the name of the blocked service with note service
	Policy     int64     `json:"policy"`            // the device's today, the default one without a device
	Domain     string    `json:"domain,omitempty"`  // the registrable one name is below, missing when there is none
	Route      string    `json:"route,omitempty"`   // the name of the DNS route the answer came by, while there is one

	ListRemoved   bool           `json:"listRemoved,omitempty"` // a list decided that is gone since: no own rule did
	AnswerInfo    *addrinfo.Info `json:"answerInfo"`            // of answerIp, stale or not, null when nothing is stored
	AnswerPublic  bool           `json:"answerPublic"`          // answerIp can be looked up
	AnswerNetwork *asnet.Network `json:"answerNetwork"`         // whose answerIp is, null for unknown
}

// topDevice is one of the devices that ask most, added up from device_hour.
// Table: -
type topDevice struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	IP      string `json:"ip"`
	Queries int64  `json:"queries"`
	Blocked int64  `json:"blocked"`
}

// topBlocked is one of the names blocked most, added up from blocked_hour.
// Table: -
type topBlocked struct {
	Name  string `json:"name"`
	Class string `json:"class"`
	Count int64  `json:"count"`
}
