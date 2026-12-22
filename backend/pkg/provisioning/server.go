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
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/elimity-com/scim"
	"github.com/elimity-com/scim/optional"
	"github.com/elimity-com/scim/schema"
	_ "github.com/lib/pq"
)

type Config struct {
	Database, Token, GroupID, GroupName, BaseURL string
}

type Server struct {
	directory
	http     *http.Server
	verifier *oidc.IDTokenVerifier
}

func (d *directory) handler(cfg Config) (http.Handler, error) {
	server, err := scim.NewServer(&scim.ServerArgs{
		ServiceProviderConfig: &scim.ServiceProviderConfig{SupportPatch: true, SupportFiltering: true, MaxResults: 500,
			AuthenticationSchemes: []scim.AuthenticationScheme{{Type: scim.AuthenticationTypeOauthBearerToken,
				Name: "Bearer", Description: "Provisioning token", Primary: true}}},
		ResourceTypes: []scim.ResourceType{
			{ID: optional.NewString("User"), Name: "User", Endpoint: "/Users", Schema: schema.CoreUserSchema(), Handler: collection{d, false}},
			{ID: optional.NewString("Group"), Name: "Group", Endpoint: "/Groups", Schema: schema.CoreGroupSchema(), Handler: collection{d, true}},
		},
	}, scim.WithBaseURL(cfg.BaseURL))
	if err != nil {
		return nil, err
	}
	route := http.StripPrefix("/scim/v2", server)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/scim+json")
		if len(r.Header.Values("Authorization")) != 1 || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+cfg.Token)) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:Error"}, "status": "401"})
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/scim/v2/") {
			http.NotFound(w, r)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 512<<10)
		route.ServeHTTP(w, r)
	}), nil
}

// Start opens a separate internal listener. A configured server must initialize
// successfully before the application's ordinary listener is opened.
func Start(ctx context.Context, path, issuer, client string) (*Server, error) {
	raw, err := os.ReadFile(path)
	var cfg Config
	if err != nil || json.Unmarshal(raw, &cfg) != nil || !validID(cfg.GroupID) || cfg.GroupName == "" || len(cfg.Token) < 40 || cfg.Database == "" || cfg.BaseURL == "" || client == "" || !strings.HasPrefix(issuer, "https://") {
		return nil, errors.New("invalid provisioning configuration")
	}
	db, err := sql.Open("postgres", cfg.Database)
	if err != nil {
		return nil, errors.New("invalid provisioning database")
	}
	db.SetMaxOpenConns(6)
	db.SetMaxIdleConns(2)
	db.SetConnMaxLifetime(10 * time.Minute)
	s := &Server{directory: directory{db, cfg.GroupID, cfg.GroupName}}
	ok := false
	defer func() {
		if !ok {
			db.Close()
		}
	}()
	if err = s.transaction(ctx, false, func(*state) error { return nil }); err != nil {
		return nil, errors.New("provisioning directory unavailable")
	}
	discovery, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	provider, err := oidc.NewProvider(discovery, issuer)
	if err != nil {
		return nil, errors.New("provisioning issuer unavailable")
	}
	s.verifier = provider.Verifier(&oidc.Config{ClientID: client})
	handler, err := s.handler(cfg)
	if err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp", ":8789")
	if err != nil {
		return nil, err
	}
	s.http = &http.Server{Handler: handler, ReadTimeout: 10 * time.Second, ReadHeaderTimeout: 4 * time.Second, WriteTimeout: 12 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	ok = true
	go func() { _ = s.http.Serve(listener) }()
	return s, nil
}

func (s *Server) Close() {
	_ = s.http.Close()
	_ = s.db.Close()
}

func (s *Server) Authorize(w http.ResponseWriter, r *http.Request, token string) bool {
	id, err := s.verifier.Verify(r.Context(), token)
	if err != nil {
		http.Error(w, "OIDC authentication required", http.StatusUnauthorized)
		return false
	}
	return s.AllowSubject(w, r, id.Subject)
}

func (s *Server) AllowSubject(w http.ResponseWriter, r *http.Request, sub string) bool {
	if !s.allowed(r.Context(), sub) {
		http.Error(w, "Dashboard access is not provisioned", http.StatusForbidden)
		return false
	}
	return true
}
