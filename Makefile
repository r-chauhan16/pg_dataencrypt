MODULES = pg_dataencrypt
EXTENSION = pg_dataencrypt
DATA = pg_dataencrypt--1.0.sql
PGFILEDESC = "pg_dataencrypt - Dynamic Data Masking Executor Hook"

PG_CONFIG = pg_config
PGXS := $(shell $(PG_CONFIG) --pgxs)
include $(PGXS)
