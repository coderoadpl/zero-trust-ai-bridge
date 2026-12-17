CREATE TABLE "rate_limit_counters" (
	"credential_id" uuid NOT NULL,
	"bucket" text NOT NULL,
	"window_start" timestamp with time zone NOT NULL,
	"count" integer NOT NULL,
	CONSTRAINT "rate_limit_counters_credential_id_bucket_window_start_pk" PRIMARY KEY("credential_id","bucket","window_start")
);
