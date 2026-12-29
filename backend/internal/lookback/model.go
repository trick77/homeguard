package lookback

// device is a device to look back at.
// Table: device
type device struct{ id, policy int64 }

// asked is a name and when a device last asked for it, from the query log or the device's profile.
// Table: query
type asked struct {
	name string
	at   int64
}
