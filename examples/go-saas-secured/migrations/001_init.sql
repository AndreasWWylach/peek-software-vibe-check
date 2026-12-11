-- Tenant aggregate root: referenced by two or more other tables, referencing none.
CREATE TABLE organizations (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL
);

-- Tenant-scoped: organization_id references the aggregate root.
CREATE TABLE projects (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id),
    name TEXT NOT NULL
);

-- Tenant-scoped: same scope column, second table (discovery needs ≥2 references).
CREATE TABLE api_keys (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id),
    key_hash TEXT NOT NULL
);

-- Deliberately global entity: no tenant FK (audit trail).
CREATE TABLE audit_logs (
    id UUID PRIMARY KEY,
    event TEXT NOT NULL
);
