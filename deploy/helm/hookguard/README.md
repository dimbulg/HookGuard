# HookGuard Helm Chart

Deploy HookGuard (`ingress`, `forwarder`, `management`, and `cron`) onto Kubernetes with HorizontalPodAutoscalers, Prometheus scrape annotations, and liveness/readiness probes.

## Prerequisites

- External PostgreSQL 15+ (initialized with `docker/postgres/init.sql`)
- External Redis 7+ configured with `--maxmemory-policy noeviction` and AOF enabled
- A Kubernetes Secret named `hookguard-secrets`:

```bash
kubectl create secret generic hookguard-secrets \
  --from-literal=DATABASE_URL="postgres://hookguard:strongpass@pg.internal:5432/hookguard?sslmode=require" \
  --from-literal=REDIS_URL="redis.internal:6379" \
  --from-literal=HOOKGUARD_ENCRYPTION_KEY="$(openssl rand -base64 32)" \
  --from-literal=HOOKGUARD_API_KEY="$(openssl rand -hex 32)" \
  --from-literal=HOOKGUARD_SESSION_SECRET="$(openssl rand -hex 32)"
```

## Install

```bash
helm upgrade --install hookguard ./deploy/helm/hookguard \
  --namespace hookguard \
  --create-namespace
```
