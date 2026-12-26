-- Schema change 6: the catalogue is compared with the backend
-- (docs/decisions/0064-the-catalogue-and-the-backend-compared.md).

-- Which keys of a page of the backend the catalogue knows, by their
-- references. A hash, because a reference may have 64 KiB.
CREATE INDEX objects_by_reference ON objects USING hash (key_ref);
