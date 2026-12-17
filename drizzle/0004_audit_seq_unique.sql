CREATE UNIQUE INDEX IF NOT EXISTS "audit_events_seq_unique_idx" ON "audit_events" USING btree ("seq");
