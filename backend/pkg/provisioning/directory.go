/*
Copyright 2026 Headlamp contributors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Package provisioning provides an optional, single-group Keycloak SCIM directory.
package provisioning

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/elimity-com/scim"
	se "github.com/elimity-com/scim/errors"
	"github.com/elimity-com/scim/optional"
	"github.com/google/uuid"
)

type attrs = scim.ResourceAttributes
type entry struct {
	Data              attrs
	Created, Modified time.Time
}

type state struct {
	Users map[string]*entry
	Group *entry
}

type directory struct {
	db                 *sql.DB
	groupID, groupName string
}

type collection struct {
	*directory
	group bool
}

// Serialize each write against one small directory snapshot. This keeps multi-op
// updates and cross-resource changes atomic, including during rolling upgrades.
func (d *directory) transaction(ctx context.Context, write bool, fn func(*state) error) error {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	q := "SELECT data FROM directory WHERE singleton"
	if write {
		q += " FOR UPDATE"
	}
	var raw []byte
	if err = tx.QueryRowContext(ctx, q).Scan(&raw); err != nil {
		return err
	}
	var s state
	if err = json.Unmarshal(raw, &s); err != nil || s.Users == nil {
		return errors.New("invalid directory")
	}
	if err = fn(&s); err != nil {
		return err
	}
	if write {
		raw, err = json.Marshal(s)
		if err != nil {
			return err
		}
		if len(raw) > 8<<20 {
			return se.ScimErrorTooMany
		}
		if _, err = tx.ExecContext(ctx, "UPDATE directory SET data=$1 WHERE singleton", string(raw)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (d *directory) allowed(ctx context.Context, sub string) bool {
	if !validID(sub) {
		return false
	}
	return d.transaction(ctx, false, func(s *state) error {
		u := s.Users[sub]
		if u == nil || u.Data["active"] != true || s.Group == nil || s.Group.Data["externalId"] != d.groupID ||
			s.Group.Data["displayName"] != d.groupName || !contains(s.Group.Data["members"], sub) {
			return se.ScimErrorInvalidValue
		}
		return nil
	}) == nil
}

func validID(id string) bool {
	uid, e := uuid.Parse(id)
	return e == nil && uid != uuid.Nil && uid.String() == id
}

func contains(raw any, id string) bool {
	list, _ := raw.([]any)
	for _, v := range list {
		m, _ := v.(map[string]any)
		if m["value"] == id {
			return true
		}
	}
	return false
}

func (c collection) find(s *state, id string) *entry {
	if !c.group {
		return s.Users[id]
	}
	if id == c.groupID {
		return s.Group
	}
	return nil
}

func (c collection) resource(s *state, e *entry) scim.Resource {
	a := maps.Clone(e.Data)
	id := a["externalId"].(string)
	delete(a, "externalId")
	if !c.group && s.Group != nil && contains(s.Group.Data["members"], id) {
		a["groups"] = []any{map[string]any{"value": c.groupID, "display": c.groupName, "type": "direct"}}
	}
	return scim.Resource{ID: id, ExternalID: optional.NewString(id), Attributes: a,
		Meta: scim.Meta{Created: &e.Created, LastModified: &e.Modified}}
}

func (c collection) Get(r *http.Request, id string) (out scim.Resource, err error) {
	err = c.transaction(r.Context(), false, func(s *state) error {
		e := c.find(s, id)
		if e == nil {
			return se.ScimErrorResourceNotFound(id)
		}
		out = c.resource(s, e)
		return nil
	})
	return
}

func (c collection) GetAll(r *http.Request, p scim.ListRequestParams) (out scim.Page, err error) {
	out.Resources = []scim.Resource{}
	err = c.transaction(r.Context(), false, func(s *state) error {
		ids := slices.Sorted(maps.Keys(s.Users))
		if c.group {
			ids = []string{c.groupID}
		}
		for _, id := range ids {
			e := c.find(s, id)
			if e == nil {
				continue
			}
			res := c.resource(s, e)
			a := maps.Clone(res.Attributes)
			a["id"], a["externalId"] = id, id
			if p.FilterValidator != nil && p.FilterValidator.PassesFilter(a) != nil {
				continue
			}
			out.TotalResults++
			if out.TotalResults >= p.StartIndex && len(out.Resources) < min(500, p.Count) {
				out.Resources = append(out.Resources, res)
			}
		}
		return nil
	})
	return
}

func (c collection) Search(r *http.Request, p scim.SearchParams) (scim.Page, error) {
	return c.GetAll(r, scim.ListRequestParams{Count: p.Count, StartIndex: p.StartIndex, FilterValidator: p.FilterValidator})
}

func (c collection) validate(s *state, id string, a attrs) error {
	if a["externalId"] != id {
		return se.ScimErrorMutability
	}
	if c.group {
		if id != c.groupID || a["displayName"] != c.groupName {
			return se.ScimErrorMutability
		}
		if a["members"] == nil {
			a["members"] = []any{}
		}
		list, ok := a["members"].([]any)
		if !ok {
			return se.ScimErrorInvalidValue
		}
		unique := []any{}
		for _, val := range list {
			m, _ := val.(map[string]any)
			key, _ := m["value"].(string)
			if s.Users[key] == nil || (m["type"] != nil && m["type"] != "User") {
				return se.ScimErrorInvalidValue
			}
			if !contains(unique, key) {
				unique = append(unique, map[string]any{"value": key, "type": "User"})
			}
		}
		a["members"] = unique
		return nil
	}
	name, _ := a["userName"].(string)
	if strings.TrimSpace(name) == "" || id == c.groupID || len(name) > 255 {
		return se.ScimErrorInvalidValue
	}
	for k, e := range s.Users {
		n, _ := e.Data["userName"].(string)
		if k != id && strings.EqualFold(n, name) {
			return se.ScimErrorUniqueness
		}
	}
	if _, ok := a["active"]; !ok {
		a["active"] = false
	}
	if _, ok := a["active"].(bool); !ok {
		return se.ScimErrorInvalidValue
	}
	for k := range a {
		if strings.EqualFold(k, "password") || strings.EqualFold(k, "groups") {
			delete(a, k)
		}
	}
	return nil
}

func (c collection) save(r *http.Request, id string, a attrs, ops []scim.PatchOperation, create bool) (out scim.Resource, err error) {
	if !validID(id) {
		return out, se.ScimErrorInvalidValue
	}
	err = c.transaction(r.Context(), true, func(s *state) error {
		old := c.find(s, id)
		now := time.Now().UTC()
		e := &entry{Data: a, Created: now, Modified: now}
		if create {
			if old != nil {
				return se.ScimErrorUniqueness
			}
		} else {
			if old == nil {
				return se.ScimErrorResourceNotFound(id)
			}
			e.Created = old.Created
			if ops != nil {
				e.Data = old.Data
				for _, op := range ops {
					if err := apply(e.Data, op, c.group); err != nil {
						return err
					}
				}
			}
		}
		if e.Data["externalId"] == nil {
			e.Data["externalId"] = id
		}
		if err := c.validate(s, id, e.Data); err != nil {
			return err
		}
		if c.group {
			s.Group = e
		} else {
			s.Users[id] = e
		}
		out = c.resource(s, e)
		return nil
	})
	return
}

func (c collection) Create(r *http.Request, a attrs) (scim.Resource, error) {
	id, _ := a["externalId"].(string)
	return c.save(r, id, a, nil, true)
}

func (c collection) Replace(r *http.Request, id string, a attrs) (scim.Resource, error) {
	return c.save(r, id, a, nil, false)
}

func (c collection) Patch(r *http.Request, id string, ops []scim.PatchOperation) (scim.Resource, error) {
	return c.save(r, id, nil, ops, false)
}

func (c collection) Delete(r *http.Request, id string) error {
	return c.transaction(r.Context(), true, func(s *state) error {
		if c.find(s, id) == nil {
			return se.ScimErrorResourceNotFound(id)
		}
		if c.group {
			s.Group = nil
			return nil
		}
		delete(s.Users, id)
		if s.Group != nil && contains(s.Group.Data["members"], id) {
			s.Group.Data["members"] = slices.DeleteFunc(s.Group.Data["members"].([]any), func(v any) bool { return v.(map[string]any)["value"] == id })
			s.Group.Modified = time.Now().UTC()
		}
		return nil
	})
}
