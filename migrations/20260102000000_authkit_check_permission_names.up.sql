-- Permissions are compared as "resource:action", so neither part may hold a colon.
ALTER TABLE permissions ADD CONSTRAINT permissions_name_check
    CHECK (resource <> '' AND action <> '' AND strpos(resource || action, ':') = 0);
