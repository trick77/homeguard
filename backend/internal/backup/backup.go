// Package backup exports the configuration as one document and restores it from one. What is history or learned is
// never in it.
package backup

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"

	"github.com/trick77/ship/kit/logging"

	"github.com/trick77/homeguard/internal/behaviour"
	"github.com/trick77/homeguard/internal/device"
	"github.com/trick77/homeguard/internal/dnsconf"
	"github.com/trick77/homeguard/internal/identify"
	"github.com/trick77/homeguard/internal/incident"
	"github.com/trick77/homeguard/internal/lists"
	"github.com/trick77/homeguard/internal/update"
)

// Version is that of the documents this server writes. Older ones are read by filling in what they did not have and
// translating what they call by another name; it is raised only when an older document cannot be read with defaults.
const Version = 3

// ErrInvalid wraps what is wrong with a document as a whole; a fault in a section is its package's ErrInvalid. The text
// is safe to show.
var ErrInvalid = errors.New("invalid backup")

// Document is the configuration. A section holds what its package owns and refers to others by what the owner calls
// them, never by an id of the database. Two exports of the same state are equal.
type Document struct {
	Version   int                      `json:"version"`
	Lists     *lists.Backup            `json:"lists"` // with the own domains and the policies
	DNS       *dnsconf.Backup          `json:"dns"`
	Behaviour *behaviour.Backup        `json:"behaviour"`
	Devices   []device.Backup          `json:"devices"`  // those the owner named or put into a policy
	Channels  []incident.ChannelBackup `json:"channels"` // their URLs as stored, encrypted
	// UpdateCheck is whether to ask for newer releases. Files from before it have none: a restore then leaves it alone.
	UpdateCheck *bool `json:"updateCheck,omitempty"`
	// AutoIdentify is whether to find out by itself what unknown devices are. Missing in older files, as UpdateCheck.
	AutoIdentify *bool `json:"autoIdentify,omitempty"`
}

// Report is what the owner has to know after a restore. Its lists are never nil and hold no URL.
type Report struct {
	SkippedChannels []string `json:"skippedChannels"` // names: another key encrypted their URL
	SkippedLists    []string `json:"skippedLists"`    // ids of catalogue lists this version does not know
	SkippedServices []string `json:"skippedServices"` // the same of blocked services, each with its profile
	SkippedDevices  []string `json:"skippedDevices"`  // names or addresses: another device has their address here
	// NotReloaded says which parts of the server still run on the old configuration, "lists", "devices" or "dns". The
	// new one is stored, a restart brings it in.
	NotReloaded []string `json:"notReloaded"`
}

// Options is whose configuration it is. All are needed.
type Options struct {
	DB        *sql.DB
	Log       *slog.Logger
	Lists     *lists.Manager
	DNSConf   *dnsconf.Conf
	Devices   *device.Devices
	Behaviour *behaviour.Engine
	Incidents *incident.Tracker
	Updates   *update.Checker
	Identify  *identify.Service
}

// Service exports and restores. Safe for concurrent use.
type Service struct{ opt Options }

// New returns a Service.
func New(o Options) *Service { return &Service{opt: o} }

// Export returns the configuration.
func (s *Service) Export(ctx context.Context) (Document, error) {
	d, err := s.export(ctx)
	if err != nil {
		return Document{}, fmt.Errorf("export: %w", err)
	}
	return d, nil
}

func (s *Service) export(ctx context.Context) (Document, error) {
	d := Document{Version: Version}
	// Before the transaction, on a connection of their own: nothing else in the document refers to them.
	settings, err := s.opt.DNSConf.Settings(ctx)
	if err != nil {
		return d, err
	}
	watch, err := s.opt.Behaviour.Settings(ctx)
	if err != nil {
		return d, err
	}
	d.Behaviour = new(behaviour.NewBackup(watch))
	updates, err := s.opt.Updates.State(ctx)
	if err != nil {
		return d, err
	}
	d.UpdateCheck = &updates.Enabled
	identifies, err := s.opt.Identify.Enabled(ctx)
	if err != nil {
		return d, err
	}
	d.AutoIdentify = &identifies

	// One snapshot: a device must not name a policy that was deleted after the policies were read.
	tx, err := s.opt.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return d, err
	}
	defer func() { _ = tx.Rollback() }()
	ls, err := s.opt.Lists.Backup(ctx, tx)
	if err != nil {
		return d, err
	}
	dns, err := s.opt.DNSConf.Backup(ctx, tx, settings)
	if err != nil {
		return d, err
	}
	d.Lists, d.DNS = &ls, &dns
	if d.Devices, err = s.opt.Devices.Backup(ctx, tx); err != nil {
		return d, err
	}
	d.Channels, err = s.opt.Incidents.Backup(ctx, tx)
	return d, err
}

// checked is a Document that can be restored.
type checked struct {
	lists     lists.CheckedBackup
	dns       dnsconf.CheckedBackup
	behaviour behaviour.Settings
	devices   []device.Backup
	channels  []incident.CheckedChannel
	updates   *bool // nil: not in the file
	identify  *bool // as updates
}

func check(d Document) (c checked, err error) {
	if d.Version < 1 || d.Version > Version {
		return c, fmt.Errorf("%w: version %d is unknown, this server reads versions 1 to %d", ErrInvalid, d.Version, Version)
	}
	if d.Lists == nil || d.DNS == nil || d.Behaviour == nil {
		return c, fmt.Errorf("%w: lists, dns and behaviour are all needed", ErrInvalid)
	}
	if c.lists, err = lists.CheckBackup(lists.UpgradeBackup(*d.Lists, d.Version)); err != nil {
		return c, err
	}
	if c.dns, err = dnsconf.CheckBackup(*d.DNS); err != nil {
		return c, err
	}
	if c.behaviour, err = behaviour.CheckBackup(*d.Behaviour); err != nil {
		return c, err
	}
	if c.devices, err = device.CheckBackup(d.Devices, c.lists.HasPolicy); err != nil {
		return c, err
	}
	c.updates, c.identify = d.UpdateCheck, d.AutoIdentify
	c.channels, err = incident.CheckBackup(d.Channels)
	return c, err
}

// Restore replaces the configuration by d and leaves the history alone. A fault in d changes nothing; the error names
// the entry and quotes no URL.
func (s *Service) Restore(ctx context.Context, d Document) (Report, error) {
	c, err := check(d)
	if err != nil {
		return Report{}, err
	}
	// From here on a caller that goes away must not leave the running state behind the database.
	ctx = context.WithoutCancel(ctx)
	r := Report{
		SkippedChannels: []string{}, SkippedLists: []string{}, SkippedServices: []string{}, SkippedDevices: []string{},
		NotReloaded: []string{},
	}
	restored, err := s.store(ctx, c, &r)
	if err != nil {
		return Report{}, fmt.Errorf("restore: %w", err)
	}
	for _, part := range []struct {
		name   string
		reload func() error
	}{
		{"lists", func() error { return s.opt.Lists.AfterRestore(ctx, restored) }},
		{"devices", func() error { return s.opt.Devices.AfterRestore(ctx) }},
		{"dns", func() error { return s.opt.DNSConf.AfterRestore(ctx) }},
	} {
		if err := part.reload(); err != nil {
			s.opt.Log.Error("loading the restored configuration failed", "part", part.name, logging.Err(err))
			r.NotReloaded = append(r.NotReloaded, part.name)
		}
	}
	s.opt.Behaviour.AfterRestore()
	s.opt.Updates.AfterRestore()
	s.opt.Identify.AfterRestore()
	s.opt.Log.Info("configuration restored", "skipped_channels", len(r.SkippedChannels),
		"skipped_lists", len(r.SkippedLists), "skipped_services", len(r.SkippedServices), "skipped_devices", len(r.SkippedDevices))
	return r, nil
}

// store writes all of it in one transaction and adds what it skips to r.
func (s *Service) store(ctx context.Context, c checked, r *Report) (lists.Restored, error) {
	tx, err := s.opt.DB.BeginTx(ctx, nil)
	if err != nil {
		return lists.Restored{}, err
	}
	defer func() { _ = tx.Rollback() }() // no-op after the commit
	restored, err := s.opt.Lists.RestoreTx(ctx, tx, c.lists)
	if err != nil {
		return restored, err
	}
	devices, err := s.opt.Devices.RestoreTx(ctx, tx, c.devices, restored.Policies)
	if err != nil {
		return restored, err
	}
	if err := s.opt.DNSConf.RestoreTx(ctx, tx, c.dns); err != nil {
		return restored, err
	}
	if err := s.opt.Behaviour.RestoreTx(ctx, tx, c.behaviour); err != nil {
		return restored, err
	}
	if c.updates != nil {
		if err := s.opt.Updates.RestoreTx(ctx, tx, *c.updates); err != nil {
			return restored, err
		}
	}
	if c.identify != nil {
		if err := s.opt.Identify.RestoreTx(ctx, tx, *c.identify); err != nil {
			return restored, err
		}
	}
	channels, err := s.opt.Incidents.RestoreTx(ctx, tx, c.channels)
	if err != nil {
		return restored, err
	}
	r.SkippedLists = append(r.SkippedLists, restored.Skipped...)
	r.SkippedServices = append(r.SkippedServices, restored.SkippedServices...)
	r.SkippedDevices = append(r.SkippedDevices, devices...)
	r.SkippedChannels = append(r.SkippedChannels, channels...)
	return restored, tx.Commit()
}
