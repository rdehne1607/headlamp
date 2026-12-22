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

package provisioning

import (
	"database/sql"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestDirectory(t *testing.T) {
	pg := os.Getenv("SCIM_TEST_DATABASE")
	if pg == "" {
		t.Skip("set SCIM_TEST_DATABASE for PostgreSQL lifecycle tests")
	}
	db, err := sql.Open("postgres", pg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`CREATE TEMP TABLE directory(singleton bool primary key,data jsonb);
 INSERT INTO directory VALUES(true,'{"Users":{}}')`); err != nil {
		t.Fatal(err)
	}
	const uid = "8adc2e49-c383-466e-8e40-f2cedccaa11f"
	const gid = "103521c5-6336-4ab9-9bfa-0fcdfab445f7"
	const group = "/Groups/" + gid
	const user = "/Users/" + uid
	const patch = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[`
	const create = `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"viewer","externalId":"` + uid + `","active":true,"emails":[{"value":"a@example.org","primary":true}],"name":{"givenName":"Ada","familyName":"Test"}}`
	const team = `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"externalId":"` + gid + `","displayName":"admins","members":[]}`
	d := directory{db, gid, "admins"}
	h, err := d.handler(Config{Token: "example", BaseURL: "http://scim.example.org/scim/v2"})
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, url, body string, status int) map[string]any {
		t.Helper()
		req := httptest.NewRequest(method, "http://scim.example.org/scim/v2"+url, strings.NewReader(body))
		if status != 401 {
			req.Header.Set("Authorization", "Bearer example")
		}
		req.Header.Set("Content-Type", "application/scim+json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("%s %s status %d expected %d: %.300s", method, url, w.Code, status, w.Body.String())
		}
		data := map[string]any{}
		if status != 204 {
			if err := json.Unmarshal(w.Body.Bytes(), &data); err != nil {
				t.Fatal(err)
			}
		}
		return data
	}
	allowed := func(want bool) {
		t.Helper()
		if d.allowed(t.Context(), uid) != want {
			t.Fatalf("expected access %v", want)
		}
	}
	call("GET", "/Users", "", 401)
	for _, p := range []string{"/ServiceProviderConfig", "/ResourceTypes", "/Schemas"} {
		res := call("GET", p, "", 200)
		if p != "/ServiceProviderConfig" && res["totalResults"].(float64) < 2 {
			t.Fatal("discovery incomplete")
		}
	}
	call("POST", "/Groups", strings.Replace(team, "admins", "different", 1), 400)
	call("POST", "/Groups", team, 201)
	call("POST", "/Users", create, 201)
	call("POST", "/Users", create, 409)
	call("POST", "/Users", strings.Replace(create, uid, "ff1e51ac-8709-4569-8248-2db57b310b7e", 1), 409)
	if res := call("GET", "/Users?count=0", "", 200); res["totalResults"] != float64(1) || len(res["Resources"].([]any)) != 0 {
		t.Fatal("count-only query failed")
	}
	call("POST", "/Users/.search", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"filter":"active eq true"}`, 200)
	call("PATCH", user, patch+`{"op":"replace","path":"name.givenName","value":"New"}]}`, 200)
	if call("GET", user, "", 200)["name"].(map[string]any)["givenName"] != "New" {
		t.Fatal("patch failed")
	}
	allowed(false)
	for _, f := range []string{"userName+eq+%22viewer%22", "externalId+eq+%22" + uid + "%22"} {
		res := call("GET", "/Users?filter="+f, "", 200)
		if res["totalResults"] != float64(1) {
			t.Fatal(res)
		}
	}
	call("PATCH", group, patch+`{"op":"add","path":"members","value":[{"value":"`+uid+`"}]}]}`, 200)
	allowed(true)
	call("PUT", user, strings.Replace(create, "viewer", "updated", 1), 200)
	call("PATCH", user, patch+`{"op":"replace","path":"active","value":false},{"op":"replace","path":"externalId","value":"other"}]}`, 400)
	allowed(true)
	call("PATCH", user, patch+`{"op":"replace","path":"active","value":false}]}`, 200)
	allowed(false)
	call("PATCH", user, patch+`{"op":"replace","value":{"active":true}}]}`, 200)
	allowed(true)
	call("PATCH", group, patch+`{"op":"remove","path":"members[value eq \"`+uid+`\"]"}]}`, 200)
	allowed(false)
	call("PUT", group, strings.Replace(team, `"members":[]`, `"members":[{"value":"`+uid+`"}]`, 1), 200)
	allowed(true)
	call("DELETE", user, "", 204)
	allowed(false)
	call("GET", user, "", 404)
	call("POST", "/Users", create, 201)
	allowed(false)
	call("DELETE", group, "", 204)
	call("GET", group, "", 404)
}
