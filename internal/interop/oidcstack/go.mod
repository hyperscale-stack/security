module github.com/hyperscale-stack/security/internal/interop/oidcstack

go 1.27.3

replace github.com/hyperscale-stack/security => ../../../

replace github.com/hyperscale-stack/security/oidc/client => ../../../oidc/client

replace github.com/hyperscale-stack/security/oidc/client/store/sql => ../../../oidc/client/store/sql

replace github.com/hyperscale-stack/security/oidc/client/store/redis => ../../../oidc/client/store/redis

replace github.com/hyperscale-stack/security/oidc/provider => ../../../oidc/provider

replace github.com/hyperscale-stack/security/oauth2 => ../../../oauth2

replace github.com/hyperscale-stack/security/jwt => ../../../jwt

replace github.com/hyperscale-stack/security/bearer => ../../../bearer

require (
	github.com/go-sql-driver/mysql v1.11.0
	github.com/hyperscale-stack/security v0.0.0-00010101000000-000000000000
	github.com/hyperscale-stack/security/jwt v0.0.0-00010101000000-000000000000
	github.com/hyperscale-stack/security/oauth2 v0.0.0-00010101000000-000000000000
	github.com/hyperscale-stack/security/oidc/client v0.0.0-00010101000000-000000000000
	github.com/hyperscale-stack/security/oidc/client/store/redis v0.0.0-00010101000000-000000000000
	github.com/hyperscale-stack/security/oidc/client/store/sql v0.0.0-00010101000000-000000000000
	github.com/hyperscale-stack/security/oidc/provider v0.0.0-00010101000000-000000000000
	github.com/jackc/pgx/v5 v5.13.0
	github.com/redis/go-redis/v9 v9.24.1
	github.com/stretchr/testify v1.12.1
)

require (
	filippo.io/edwards25519 v1.2.0 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/go-jose/go-jose/v4 v4.1.9 // indirect
	github.com/go-logr/logr v1.4.4 // indirect
	github.com/go-logr/stdr v1.2.2 // indirect
	github.com/hyperscale-stack/security/bearer v0.0.0-00010101000000-000000000000 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.4 // indirect
	github.com/klauspost/compress v1.20.5 // indirect
	go.opentelemetry.io/auto/sdk v1.2.2 // indirect
	go.opentelemetry.io/otel v1.48.0 // indirect
	go.opentelemetry.io/otel/log v1.48.0 // indirect
	go.opentelemetry.io/otel/metric v1.48.0 // indirect
	go.opentelemetry.io/otel/trace v1.48.0 // indirect
	go.uber.org/atomic v1.12.0 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.44.0 // indirect
)
