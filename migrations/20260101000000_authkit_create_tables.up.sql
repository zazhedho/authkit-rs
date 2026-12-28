CREATE TABLE roles (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL CONSTRAINT roles_name_key UNIQUE,
    display_name TEXT NOT NULL,
    description TEXT,
    is_system BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE permissions (
    id UUID PRIMARY KEY,
    resource TEXT NOT NULL,
    action TEXT NOT NULL,
    description TEXT,
    CONSTRAINT permissions_resource_action_key UNIQUE (resource, action)
);

CREATE TABLE users (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role_id UUID NOT NULL REFERENCES roles(id),
    auth_version BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at TIMESTAMPTZ,
    CONSTRAINT users_email_check CHECK (email = lower(btrim(email)))
);

CREATE UNIQUE INDEX users_email_key ON users (email) WHERE deleted_at IS NULL;

CREATE TABLE role_permissions (
    role_id UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    permission_id UUID NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    PRIMARY KEY (role_id, permission_id)
);

INSERT INTO roles (id, name, display_name, description, is_system)
VALUES
    ('00000000-0000-0000-0000-000000000001', 'superadmin', 'Super Admin', 'System superadministrator', true),
    ('00000000-0000-0000-0000-000000000002', 'admin', 'Admin', 'System administrator', true),
    ('00000000-0000-0000-0000-000000000003', 'user', 'User', 'Default user role', true);

INSERT INTO permissions (id, resource, action, description)
VALUES
    ('00000000-0000-0000-0000-000000000101', 'users', 'list', 'List users'),
    ('00000000-0000-0000-0000-000000000102', 'users', 'view', 'View a user'),
    ('00000000-0000-0000-0000-000000000103', 'users', 'create', 'Create a user'),
    ('00000000-0000-0000-0000-000000000104', 'users', 'update', 'Update a user'),
    ('00000000-0000-0000-0000-000000000105', 'users', 'delete', 'Delete a user'),
    ('00000000-0000-0000-0000-000000000106', 'roles', 'view', 'View roles'),
    ('00000000-0000-0000-0000-000000000107', 'roles', 'create', 'Create a role'),
    ('00000000-0000-0000-0000-000000000108', 'roles', 'update', 'Update a role'),
    ('00000000-0000-0000-0000-000000000109', 'roles', 'delete', 'Delete a role');

INSERT INTO role_permissions (role_id, permission_id)
SELECT '00000000-0000-0000-0000-000000000002', id
FROM permissions
WHERE resource = 'users'
   OR (resource = 'roles' AND action = 'view');
