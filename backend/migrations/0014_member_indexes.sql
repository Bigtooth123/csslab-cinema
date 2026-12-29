-- The member list and profile pages look rows up by member. Without these
-- indexes each lookup scans the whole table, once per member on the list page.
CREATE INDEX IF NOT EXISTS pool_author_idx ON pool (author, removed);
CREATE INDEX IF NOT EXISTS reviews_member_idx ON reviews (member, anonymous, film);
CREATE INDEX IF NOT EXISTS choices_member_idx ON choices (member, round);
