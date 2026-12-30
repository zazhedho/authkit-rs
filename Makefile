DEV_DATABASE_URL := postgres://postgres:postgres@127.0.0.1:15433/authkit
DEV_REDIS_URL := redis://127.0.0.1:16380/0
CONSUMER_DATABASE_URL := postgres://postgres:postgres@127.0.0.1:15433/authkit_consumer

.PHONY: lint test services-up services-down sqlx-prepare sqlx-check consumer-db consumer-check hook-install

lint:
	cargo fmt --all --check
	SQLX_OFFLINE=true cargo clippy --all-targets --all-features -- -D warnings

test: services-up
	SQLX_OFFLINE=true AUTHKIT_DATABASE_URL=$(DEV_DATABASE_URL) AUTHKIT_TEST_REDIS_URL=$(DEV_REDIS_URL) DATABASE_URL=$(DEV_DATABASE_URL) cargo test --all-features

services-up:
	docker compose up -d --wait

services-down:
	docker compose down --volumes

sqlx-prepare: services-up
	AUTHKIT_DATABASE_URL=$(DEV_DATABASE_URL) cargo sqlx migrate run
	AUTHKIT_DATABASE_URL=$(DEV_DATABASE_URL) cargo sqlx prepare -- --all-targets --all-features
	$(MAKE) consumer-db
	cd tests/consumer && AUTHKIT_DATABASE_URL=$(DEV_DATABASE_URL) DATABASE_URL=$(CONSUMER_DATABASE_URL) cargo sqlx prepare -- --all-targets --all-features

sqlx-check: services-up
	AUTHKIT_DATABASE_URL=$(DEV_DATABASE_URL) cargo sqlx migrate run
	AUTHKIT_DATABASE_URL=$(DEV_DATABASE_URL) cargo sqlx prepare --check -- --all-targets --all-features

consumer-db: services-up
	@if ! docker compose exec -T postgres psql -U postgres -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname = 'authkit_consumer'" | grep -q '^1$$'; then docker compose exec -T postgres createdb -U postgres authkit_consumer; fi
	docker compose exec -T postgres psql -U postgres -d authkit_consumer -c 'CREATE TABLE IF NOT EXISTS consumer_records (id BIGINT PRIMARY KEY, note TEXT NOT NULL)'

consumer-check: consumer-db
	cd tests/consumer && cargo clean
	cd tests/consumer && env -u DATABASE_URL -u AUTHKIT_DATABASE_URL SQLX_OFFLINE=true cargo check --locked
	cd tests/consumer && cargo clean
	cd tests/consumer && env -u SQLX_OFFLINE -u AUTHKIT_DATABASE_URL DATABASE_URL=$(CONSUMER_DATABASE_URL) cargo check --locked

hook-install:
	git config core.hooksPath .githooks
