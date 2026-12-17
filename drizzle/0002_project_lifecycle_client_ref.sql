CREATE UNIQUE INDEX "operation_records_project_id_client_ref_idx" ON "operation_records" USING btree ("project_id","client_ref");
