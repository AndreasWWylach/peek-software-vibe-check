-- 001_init.sql — the go-saas schema.
-- `organizations` is the tenant root: two other tables reference it, which
-- lets tenant discovery identify the aggregate root and the
-- `organization_id` scope column.

CREATE TABLE organizations (
  id UUID PRIMARY KEY,
  name TEXT NOT NULL
);

CREATE TABLE projects (
  id UUID PRIMARY KEY,
  organization_id UUID NOT NULL REFERENCES organizations(id),
  name TEXT NOT NULL
);

CREATE TABLE users (
  id UUID PRIMARY KEY,
  organization_id UUID NOT NULL REFERENCES organizations(id),
  email TEXT NOT NULL
);
