package httpapi

import "time"

// deviceBody is a device as the API lists it.
// Table: device
type deviceBody struct {
	ID            int64      `json:"id"`
	Name          string     `json:"name"`
	MAC           string     `json:"mac"` // "" for unknown
	Addresses     []string   `json:"addresses"`
	FirstSeen     time.Time  `json:"firstSeen"`
	LastSeen      time.Time  `json:"lastSeen"`
	Queries       int64      `json:"queries"`
	Blocked       int64      `json:"blocked"`
	OpenIncidents int        `json:"openIncidents"`
	MutedUntil    *time.Time `json:"mutedUntil"` // null unless in the future
}

// incidentBody is an incident with its device.
// Table: incident
type incidentBody struct {
	ID         int64     `json:"id"`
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
	Muted      bool      `json:"muted"`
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
}

// topDevice is one of the devices that ask most, counted from the query log.
// Table: -
type topDevice struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	IP      string `json:"ip"`
	Queries int64  `json:"queries"`
	Blocked int64  `json:"blocked"`
}

// topBlocked is one of the names blocked most, counted from the query log.
// Table: -
type topBlocked struct {
	Name  string `json:"name"`
	Class string `json:"class"`
	Count int64  `json:"count"`
}
