package lists

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/ncruces/go-sqlite3"

	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/safesearch"
	"github.com/trick77/homeguard/internal/store"
)

const (
	maxPolicies = 16
	// everyPolicy stands for policy_id NULL in rule: the domains that count for every policy.
	everyPolicy = 0
)

// pauses are the minutes a pause may last, the same as for the pause of all blocking.
var pauses = []int{5, 30, 60, 1440}

var (
	// ErrPolicyNotFound is a policy that does not exist.
	ErrPolicyNotFound = errors.New("profile not found")
	// ErrPolicyExists is a name that another policy has.
	ErrPolicyExists = errors.New("a profile with this name exists")
	// ErrDefaultPolicy is the removal of the default policy.
	ErrDefaultPolicy = errors.New("the default profile cannot be removed")
)

// Policies returns the default policy, then the others by name.
func (m *Manager) Policies(ctx context.Context) ([]Policy, error) {
	out, err := m.readPolicies(ctx)
	if err != nil {
		return nil, fmt.Errorf("read policies: %w", err)
	}
	rules, err := readRules(ctx, m.opt.DB)
	if err != nil {
		return nil, err
	}
	used, err := readUses(ctx, m.opt.DB)
	if err != nil {
		return nil, err
	}
	chosen, err := readServices(ctx, m.opt.DB)
	if err != nil {
		return nil, err
	}
	for i := range out {
		p := &out[i]
		p.Services = append([]string{}, chosen[p.ID].Blocked...)
		p.FreeTimes = chosen[p.ID].Free.Sorted()
		p.ServicesFreeUntil, _ = p.FreeTimes.Until(m.opt.Now())
		p.Allow, p.Block = rules[p.ID].both()
		for _, u := range used {
			if u.policy == p.ID {
				p.Lists = append(p.Lists, u.list)
			}
		}
	}
	return out, nil
}

// readPolicies reads the policies alone, without their domains and lists.
func (m *Manager) readPolicies(ctx context.Context) ([]Policy, error) {
	rows, err := m.opt.DB.QueryContext(ctx, `SELECT id, name, coalesce(paused_until, 0), safe_search, youtube, keep_dns,
			(SELECT count(*) FROM device d WHERE coalesce(d.policy_id, ?1) = policy.id)
		FROM policy ORDER BY id <> ?1, name COLLATE NOCASE, id`, filter.DefaultPolicy)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	now := m.opt.Now()
	var out []Policy
	for rows.Next() {
		p := Policy{Lists: []int64{}}
		var until int64
		if err := rows.Scan(&p.ID, &p.Name, &until, &p.SafeSearch, &p.YouTube, &p.KeepDNS, &p.Devices); err != nil {
			return nil, err
		}
		if t := time.UnixMilli(until); t.After(now) {
			p.PausedUntil = t
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func readUses(ctx context.Context, db querier) ([]use, error) {
	rows, err := db.QueryContext(ctx, `SELECT policy_id, list_id FROM policy_list ORDER BY policy_id, list_id`)
	if err != nil {
		return nil, fmt.Errorf("read the policies' lists: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []use
	for rows.Next() {
		var u use
		if err := rows.Scan(&u.policy, &u.list); err != nil {
			return nil, fmt.Errorf("read the policies' lists: %w", err)
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the policies' lists: %w", err)
	}
	return out, nil
}

// ownDomains are the owner's own domains of one policy, or of all.
type ownDomains struct{ allow, block []string }

// both returns them, never nil: the UI expects [] for none.
func (d ownDomains) both() (allow, block []string) {
	return append([]string{}, d.allow...), append([]string{}, d.block...)
}

// readRules returns the own domains by policy, sorted; those of everyPolicy count for all.
func readRules(ctx context.Context, db querier) (map[int64]ownDomains, error) {
	rows, err := db.QueryContext(ctx, `SELECT coalesce(policy_id, ?), domain, action FROM rule ORDER BY domain`, everyPolicy)
	if err != nil {
		return nil, fmt.Errorf("read rules: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := make(map[int64]ownDomains)
	for rows.Next() {
		var policy int64
		var domain, action string
		if err := rows.Scan(&policy, &domain, &action); err != nil {
			return nil, fmt.Errorf("read rules: %w", err)
		}
		d := out[policy]
		if action == store.ActionAllow {
			d.allow = append(d.allow, domain)
		} else {
			d.block = append(d.block, domain)
		}
		out[policy] = d
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read rules: %w", err)
	}
	return out, nil
}

func checkPolicyName(name string) (string, error) {
	name, err := checkName(name)
	if err == nil && name == "" {
		err = fmt.Errorf("%w: a profile needs a name", ErrInvalid)
	}
	return name, err
}

// needPolicy is ErrPolicyNotFound unless policy id exists.
func needPolicy(ctx context.Context, tx *sql.Tx, id int64) error {
	var known bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM policy WHERE id = ?)`, id).Scan(&known)
	if err == nil && !known {
		return ErrPolicyNotFound
	}
	return err
}

// policyChanged is ErrPolicyNotFound for a statement that matched no policy, ErrPolicyExists for a name taken.
func policyChanged(res sql.Result, err error) error {
	if errors.Is(err, sqlite3.CONSTRAINT_UNIQUE) {
		return ErrPolicyExists
	}
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		return ErrPolicyNotFound
	}
	return err
}

// AddPolicy adds a policy that starts as a copy of the default one: its lists, its own domains, its safe search,
// whether DNS stays here and the services it blocks with their free times, not its pause.
func (m *Manager) AddPolicy(ctx context.Context, name string) (Policy, error) {
	name, err := checkPolicyName(name)
	if err != nil {
		return Policy{}, err
	}
	var id int64
	err = m.change(ctx, "add policy", func(ctx context.Context, tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM policy`).Scan(&n); err != nil {
			return err
		}
		if n >= maxPolicies {
			return fmt.Errorf("%w: there can be no more than %d profiles", ErrInvalid, maxPolicies)
		}
		err := tx.QueryRowContext(ctx, `INSERT INTO policy (name, safe_search, youtube, keep_dns)
			SELECT ?, safe_search, youtube, keep_dns FROM policy WHERE id = ? RETURNING id`, name, filter.DefaultPolicy).Scan(&id)
		if errors.Is(err, sqlite3.CONSTRAINT_UNIQUE) {
			return ErrPolicyExists
		}
		if err != nil {
			return err
		}
		for _, q := range []string{
			`INSERT INTO policy_list (policy_id, list_id) SELECT ?1, list_id FROM policy_list WHERE policy_id = ?2`,
			`INSERT INTO rule (policy_id, domain, action) SELECT ?1, domain, action FROM rule WHERE policy_id = ?2`,
			`INSERT INTO policy_service (policy_id, service) SELECT ?1, service FROM policy_service WHERE policy_id = ?2`,
			`INSERT INTO policy_free_time (policy_id, weekday, from_min, to_min)
				SELECT ?1, weekday, from_min, to_min FROM policy_free_time WHERE policy_id = ?2`,
		} {
			if _, err := tx.ExecContext(ctx, q, id, filter.DefaultPolicy); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return Policy{}, err
	}
	ps, err := m.Policies(context.WithoutCancel(ctx))
	if err != nil {
		return Policy{}, err
	}
	i := slices.IndexFunc(ps, func(p Policy) bool { return p.ID == id })
	if i < 0 {
		return Policy{}, ErrPolicyNotFound // removed again meanwhile
	}
	return ps[i], nil
}

// RenamePolicy names a policy, the default one too.
func (m *Manager) RenamePolicy(ctx context.Context, id int64, name string) error {
	name, err := checkPolicyName(name)
	if err != nil {
		return err
	}
	return m.tx(ctx, "rename policy", func(tx *sql.Tx) error { // the filter knows no names
		return policyChanged(tx.ExecContext(ctx, `UPDATE policy SET name = ? WHERE id = ?`, name, id))
	})
}

// SetPolicyRules replaces a policy's own domains; one in both is allowed.
func (m *Manager) SetPolicyRules(ctx context.Context, id int64, allow, block []string) error {
	allow, err := normalize(allow)
	if err != nil {
		return err
	}
	block, err = normalize(block)
	if err != nil {
		return err
	}
	return m.change(ctx, "set policy rules", func(ctx context.Context, tx *sql.Tx) error {
		if err := needPolicy(ctx, tx, id); err != nil {
			return err
		}
		return writeRules(ctx, tx, id, allow, block)
	})
}

// SetPolicySafeSearch switches a policy's safe search and sets its YouTube level; a nil one stays as it is.
// ErrInvalid for an unknown level.
func (m *Manager) SetPolicySafeSearch(ctx context.Context, id int64, search *bool, youtube *string) error {
	if youtube != nil {
		if err := checkYouTube(*youtube); err != nil {
			return err
		}
	}
	return m.change(ctx, "set safe search", func(ctx context.Context, tx *sql.Tx) error {
		return policyChanged(tx.ExecContext(ctx, `UPDATE policy SET safe_search = coalesce(?, safe_search),
			youtube = coalesce(?, youtube) WHERE id = ?`, search, youtube, id))
	})
}

// SetPolicyKeepDNS switches whether a policy refuses the names of other encrypted resolvers.
func (m *Manager) SetPolicyKeepDNS(ctx context.Context, id int64, on bool) error {
	return m.change(ctx, "keep dns", func(ctx context.Context, tx *sql.Tx) error {
		return policyChanged(tx.ExecContext(ctx, `UPDATE policy SET keep_dns = ? WHERE id = ?`, on, id))
	})
}

func checkYouTube(level string) error {
	if !safesearch.ValidYouTube(level) {
		return fmt.Errorf("%w: the YouTube level is moderate, strict or empty for off", ErrInvalid)
	}
	return nil
}

// RemovePolicy deletes a policy with its own domains. Its devices fall back to the default policy in the database;
// whoever keeps their policies in memory has to be told.
func (m *Manager) RemovePolicy(ctx context.Context, id int64) error {
	if id == filter.DefaultPolicy {
		return ErrDefaultPolicy
	}
	err := m.change(ctx, "remove policy", func(ctx context.Context, tx *sql.Tx) error {
		// The foreign keys take its rules, services and policy_list rows along and clear device.policy_id.
		if err := policyChanged(tx.ExecContext(ctx, `DELETE FROM policy WHERE id = ?`, id)); err != nil {
			return err
		}
		return syncEnabled(ctx, tx)
	})
	if err != nil {
		return err
	}
	// Its end would be kept for ever. No reload can bring it back, the policy is gone from the database.
	m.opt.OnPolicyPause(id, time.Time{})
	return nil
}

// SetPolicyList switches an ads or allow list in one policy.
func (m *Manager) SetPolicyList(ctx context.Context, policyID, listID int64, on bool) error {
	return m.change(ctx, "switch list in policy", func(ctx context.Context, tx *sql.Tx) error {
		if err := needPolicy(ctx, tx, policyID); err != nil {
			return err
		}
		class, err := listClass(ctx, tx, listID)
		if err != nil {
			return err
		}
		if class == filter.Threat {
			return fmt.Errorf("%w: a threat list counts for every profile", ErrInvalid)
		}
		return useList(ctx, tx, policyID, listID, on)
	})
}

func listClass(ctx context.Context, tx *sql.Tx, id int64) (class filter.Class, err error) {
	err = tx.QueryRowContext(ctx, `SELECT class FROM list WHERE id = ?`, id).Scan(&class)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return class, err
}

// useList switches a list that is no threat list in a policy.
func useList(ctx context.Context, tx *sql.Tx, policyID, listID int64, on bool) error {
	q := `DELETE FROM policy_list WHERE policy_id = ? AND list_id = ?`
	if on {
		q = `INSERT OR IGNORE INTO policy_list (policy_id, list_id) VALUES (?, ?)`
	}
	if _, err := tx.ExecContext(ctx, q, policyID, listID); err != nil {
		return err
	}
	return syncEnabled(ctx, tx)
}

// syncEnabled makes list.enabled of the ads and allow lists say whether a policy uses them, after every change of
// policy_list and in its transaction.
func syncEnabled(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `UPDATE list SET enabled = NOT enabled
		WHERE class <> ? AND enabled <> EXISTS (SELECT 1 FROM policy_list WHERE list_id = list.id)`, filter.Threat)
	return err
}

// SetPolicyPause pauses blocking for a policy's devices from now on and returns when that ends. ErrInvalid for minutes
// that are not on offer.
func (m *Manager) SetPolicyPause(ctx context.Context, id int64, minutes int) (time.Time, error) {
	if !slices.Contains(pauses, minutes) {
		return time.Time{}, fmt.Errorf("%w: a pause lasts 5, 30, 60 or 1440 minutes", ErrInvalid)
	}
	ms := m.opt.Now().Add(time.Duration(minutes) * time.Minute).UnixMilli()
	if err := m.setPause(ctx, "pause policy", id, sql.NullInt64{Int64: ms, Valid: true}); err != nil {
		return time.Time{}, err
	}
	return time.UnixMilli(ms), nil // as Policies reads it back
}

// ResumePolicy ends a policy's pause; without one it changes nothing.
func (m *Manager) ResumePolicy(ctx context.Context, id int64) error {
	return m.setPause(ctx, "resume policy", id, sql.NullInt64{})
}

// setPause stores the end of a pause; the reload hands it on.
func (m *Manager) setPause(ctx context.Context, what string, id int64, until sql.NullInt64) error {
	return m.change(ctx, what, func(ctx context.Context, tx *sql.Tx) error {
		return policyChanged(tx.ExecContext(ctx, `UPDATE policy SET paused_until = ? WHERE id = ?`, until, id))
	})
}
