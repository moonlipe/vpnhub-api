package store

import (
	"context"
	"fmt"
	"time"
)

// Perms represents operational permissions granted by an access profile.
type Perms struct {
	Power    bool `json:"power"`
	Edit     bool `json:"edit"`
	Reveal   bool `json:"reveal"`
	Settings bool `json:"settings"`
}

func (p Perms) Or(o Perms) Perms {
	return Perms{Power: p.Power || o.Power, Edit: p.Edit || o.Edit, Reveal: p.Reveal || o.Reveal, Settings: p.Settings || o.Settings}
}

type Profile struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Perms       Perms     `json:"perms"`
	AllVPNs     bool      `json:"all_vpns"`
	VPNIDs      []int64   `json:"vpn_ids"`
	MemberIDs   []int64   `json:"member_ids"`
	UpdatedAt   time.Time `json:"updated_at"`
}

func (s *Store) ListProfiles(ctx context.Context) ([]Profile, error) {
	rows, err := s.reader.QueryContext(ctx,
		`SELECT id, name, description, perm_power, perm_edit, perm_reveal, perm_settings, all_vpns, updated_at
		 FROM profiles ORDER BY name COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	out := []Profile{}
	idx := map[int64]int{}
	for rows.Next() {
		var p Profile
		var upd int64
		if err := rows.Scan(&p.ID, &p.Name, &p.Description, &p.Perms.Power, &p.Perms.Edit,
			&p.Perms.Reveal, &p.Perms.Settings, &p.AllVPNs, &upd); err != nil {
			rows.Close()
			return nil, err
		}
		p.UpdatedAt = time.Unix(upd, 0)
		p.VPNIDs, p.MemberIDs = []int64{}, []int64{}
		idx[p.ID] = len(out)
		out = append(out, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := s.fillPairs(ctx, `SELECT profile_id, vpn_id FROM profile_vpns ORDER BY vpn_id`, func(pid, id int64) {
		if i, ok := idx[pid]; ok {
			out[i].VPNIDs = append(out[i].VPNIDs, id)
		}
	}); err != nil {
		return nil, err
	}
	if err := s.fillPairs(ctx, `SELECT profile_id, user_id FROM profile_members ORDER BY user_id`, func(pid, id int64) {
		if i, ok := idx[pid]; ok {
			out[i].MemberIDs = append(out[i].MemberIDs, id)
		}
	}); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) fillPairs(ctx context.Context, q string, fn func(a, b int64)) error {
	rows, err := s.reader.QueryContext(ctx, q)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var a, b int64
		if err := rows.Scan(&a, &b); err != nil {
			return err
		}
		fn(a, b)
	}
	return rows.Err()
}

func (s *Store) ProfileByID(ctx context.Context, id int64) (*Profile, error) {
	all, err := s.ListProfiles(ctx)
	if err != nil {
		return nil, err
	}
	for i := range all {
		if all[i].ID == id {
			return &all[i], nil
		}
	}
	return nil, ErrNotFound
}

// SaveProfile creates (ID == 0) or updates a profile with VPN scope and members in one transaction.
func (s *Store) SaveProfile(ctx context.Context, p *Profile) (int64, error) {
	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	t := now()
	id := p.ID
	if id == 0 {
		res, err := tx.ExecContext(ctx,
			`INSERT INTO profiles (name, description, perm_power, perm_edit, perm_reveal, perm_settings, all_vpns, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			p.Name, p.Description, b2i(p.Perms.Power), b2i(p.Perms.Edit), b2i(p.Perms.Reveal), b2i(p.Perms.Settings),
			b2i(p.AllVPNs), t, t)
		if err != nil {
			return 0, uniqueProfileErr(err, p.Name)
		}
		id, _ = res.LastInsertId()
	} else {
		res, err := tx.ExecContext(ctx,
			`UPDATE profiles SET name = ?, description = ?, perm_power = ?, perm_edit = ?, perm_reveal = ?,
			 perm_settings = ?, all_vpns = ?, updated_at = ? WHERE id = ?`,
			p.Name, p.Description, b2i(p.Perms.Power), b2i(p.Perms.Edit), b2i(p.Perms.Reveal), b2i(p.Perms.Settings),
			b2i(p.AllVPNs), t, id)
		if err != nil {
			return 0, uniqueProfileErr(err, p.Name)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return 0, ErrNotFound
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM profile_vpns WHERE profile_id = ?`, id); err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM profile_members WHERE profile_id = ?`, id); err != nil {
			return 0, err
		}
	}
	for _, v := range p.VPNIDs {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO profile_vpns (profile_id, vpn_id) VALUES (?, ?)`, id, v); err != nil {
			return 0, err
		}
	}
	for _, u := range p.MemberIDs {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO profile_members (profile_id, user_id) VALUES (?, ?)`, id, u); err != nil {
			return 0, err
		}
	}
	return id, tx.Commit()
}

func uniqueProfileErr(err error, name string) error {
	if isUniqueErr(err) {
		return fmt.Errorf("%w: profile %q already exists", ErrConflict, name)
	}
	return err
}

func (s *Store) DeleteProfile(ctx context.Context, id int64) error {
	res, err := s.writer.ExecContext(ctx, `DELETE FROM profiles WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) UserProfileIDs(ctx context.Context, userID int64) ([]int64, error) {
	rows, err := s.reader.QueryContext(ctx, `SELECT profile_id FROM profile_members WHERE user_id = ? ORDER BY profile_id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func (s *Store) SetUserProfiles(ctx context.Context, userID int64, profileIDs []int64) error {
	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM profile_members WHERE user_id = ?`, userID); err != nil {
		return err
	}
	for _, p := range profileIDs {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO profile_members (profile_id, user_id) VALUES (?, ?)`, p, userID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Access is the effective union of all profiles assigned to a user.
type Access struct {
	Admin   bool
	Global  Perms
	AllVPNs bool
	VPNs    map[int64]Perms
}

func (a *Access) CanView(vpnID int64) bool {
	if a.Admin || a.AllVPNs {
		return true
	}
	_, ok := a.VPNs[vpnID]
	return ok
}

func (a *Access) On(vpnID int64) Perms {
	if a.Admin {
		return Perms{Power: true, Edit: true, Reveal: true, Settings: true}
	}
	return a.VPNs[vpnID]
}

func (a *Access) Settings() bool { return a.Admin || a.Global.Settings }

func (s *Store) AccessFor(ctx context.Context, u *User) (*Access, error) {
	a := &Access{Admin: u.IsAdmin, VPNs: map[int64]Perms{}}
	if u.IsAdmin {
		a.AllVPNs = true
		a.Global = Perms{Power: true, Edit: true, Reveal: true, Settings: true}
		return a, nil
	}
	rows, err := s.reader.QueryContext(ctx,
		`SELECT p.id, p.perm_power, p.perm_edit, p.perm_reveal, p.perm_settings, p.all_vpns
		 FROM profiles p JOIN profile_members m ON m.profile_id = p.id WHERE m.user_id = ?`, u.ID)
	if err != nil {
		return nil, err
	}
	type prof struct {
		id  int64
		p   Perms
		all bool
	}
	var profs []prof
	for rows.Next() {
		var x prof
		if err := rows.Scan(&x.id, &x.p.Power, &x.p.Edit, &x.p.Reveal, &x.p.Settings, &x.all); err != nil {
			rows.Close()
			return nil, err
		}
		profs = append(profs, x)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var allPerms Perms
	for _, x := range profs {
		a.Global = a.Global.Or(x.p)
		if x.all {
			a.AllVPNs = true
			allPerms = allPerms.Or(x.p)
		}
	}
	if a.AllVPNs {
		vs, err := s.ListVPNs(ctx)
		if err != nil {
			return nil, err
		}
		for _, v := range vs {
			a.VPNs[v.ID] = allPerms
		}
	}
	for _, x := range profs {
		if x.all {
			continue
		}
		vr, err := s.reader.QueryContext(ctx, `SELECT vpn_id FROM profile_vpns WHERE profile_id = ?`, x.id)
		if err != nil {
			return nil, err
		}
		for vr.Next() {
			var id int64
			if err := vr.Scan(&id); err != nil {
				vr.Close()
				return nil, err
			}
			a.VPNs[id] = a.VPNs[id].Or(x.p)
		}
		vr.Close()
		if err := vr.Err(); err != nil {
			return nil, err
		}
	}
	return a, nil
}
