# Native SCIM provisioning for in-cluster Headlamp

With `HEADLAMP_SCIM_CONFIG` unset, the normal server is unchanged. When enabled the server requires OIDC ID tokens, an HTTPS issuer, PostgreSQL and one pinned top-level group. The deployment must supply a mounted JSON file at the configured path with `Token` (random bearer credential of at least 40 characters), `Database` (PostgreSQL connection string), `GroupID` (Keycloak UUID), `GroupName` and `BaseURL` (internal URL ending in /scim/v2).

Serve TCP 8789 only to the provisioning client. The listener speaks HTTP. Use encrypted transport between nodes or terminate TLS inside the cluster. Never forward the provisioning listener through the dashboard route. Restrict the database login to SELECT and UPDATE(data) on the single snapshot row.

```sql
CREATE TABLE directory(singleton boolean PRIMARY KEY CHECK(singleton), data jsonb NOT NULL);
INSERT INTO directory VALUES(true,'{"Users":{}}');
```

The SCIM 2.0 provider exposes ServiceProviderConfig, Schemas, ResourceTypes, Users and Groups. Supply the immutable Keycloak UUID as externalId. Provision the user as active and include the UUID in the pinned group's members. IDs correspond to externalId. User groups are derived. A missing active flag defaults to false. PATCH supports profile attributes and membership updates including filtered member removal. Nested groups, password synchronization, sorting, ETags and Bulk are outside this profile. Directory size is bounded at 8 MiB with pages of up to 500 records. Changes are serialized in PostgreSQL and a failed operation rolls back the entire request.

Provisioning can deny access at the OIDC callback and on subsequent authenticated cluster API requests. The Kubernetes API server must still validate the user and group and apply its own RBAC. Removing access here cannot revoke a Kubernetes token presented directly to the API server or close existing streams.

From backend run `go test -p 1 ./pkg/provisioning` with SCIM_TEST_DATABASE set to an isolated PostgreSQL connection URL. Tests use a temporary table and a single connection.
