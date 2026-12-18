package devserver

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/dimbulg/HookGuard/cli/internal/signing"
)

// GitOpsManifest matches the canonical JSON schema produced by `hookguard export`
// (`GET /api/endpoints/export`) so the exact same manifest can power both
// single-binary `hookguard serve` and full Postgres+Redis clusters.
type GitOpsManifest struct {
	Version   string                 `json:"version"`
	Endpoints []GitOpsEndpointConfig `json:"endpoints"`
}

type GitOpsEndpointConfig struct {
	Slug                      string            `json:"slug"`
	TargetURL                 string            `json:"target_url"`
	FanoutTargetURLs          []string          `json:"fanout_target_urls,omitempty"`
	IsActive                  *bool             `json:"is_active,omitempty"`
	IngressProvider           string            `json:"ingress_provider,omitempty"`
	IngressHMACSecret         string            `json:"ingress_hmac_secret,omitempty"`
	OutboundSigningSecret     string            `json:"outbound_signing_secret,omitempty"`
	IngressDedupeWindowSec    int               `json:"ingress_dedupe_window_sec,omitempty"`
	DeliveryTimeoutMs         int               `json:"delivery_timeout_ms,omitempty"`
	DeliveryFilterRules       *FilterRules      `json:"delivery_filter_rules,omitempty"`
	CustomHeaders             map[string]string `json:"custom_headers,omitempty"`
	RateLimitPerSec           float64           `json:"rate_limit_per_sec,omitempty"`
	RateLimitBurst            int               `json:"rate_limit_burst,omitempty"`
	CircuitBreakerThreshold   int               `json:"circuit_breaker_threshold,omitempty"`
	CircuitBreakerCooldownSec int               `json:"circuit_breaker_cooldown_sec,omitempty"`
}

// LoadManifestFile parses a HookGuard GitOps JSON manifest and expands ${ENV_VAR}
// placeholders into per-slug RoutePolicy entries for `hookguard serve`.
func LoadManifestFile(path string, defaultMaxRetries int) (map[string]RoutePolicy, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read manifest %s: %w", path, err)
	}
	expanded := os.ExpandEnv(string(raw))

	var manifest GitOpsManifest
	if err := json.Unmarshal([]byte(expanded), &manifest); err != nil {
		return nil, fmt.Errorf("parse manifest %s: %w", path, err)
	}
	if len(manifest.Endpoints) == 0 {
		return nil, fmt.Errorf("manifest %s contains no endpoints", path)
	}

	out := make(map[string]RoutePolicy, len(manifest.Endpoints))
	for i, ep := range manifest.Endpoints {
		slug := strings.TrimSpace(ep.Slug)
		if slug == "" {
			return nil, fmt.Errorf("manifest endpoint #%d is missing slug", i)
		}
		var targets []string
		if t := strings.TrimSpace(ep.TargetURL); t != "" {
			targets = append(targets, t)
		}
		for _, ft := range ep.FanoutTargetURLs {
			if t := strings.TrimSpace(ft); t != "" {
				targets = append(targets, t)
			}
		}
		provider := signing.NormalizeProvider(ep.IngressProvider)
		if provider == "" {
			provider = signing.ProviderGeneric
		}
		active := true
		if ep.IsActive != nil {
			active = *ep.IsActive
		}
		var filterEvents []string
		if ep.DeliveryFilterRules != nil {
			filterEvents = ep.DeliveryFilterRules.EventTypes
		}
		out[slug] = RoutePolicy{
			Slug:                      slug,
			Targets:                   targets,
			Provider:                  provider,
			Secret:                    strings.TrimSpace(ep.IngressHMACSecret),
			OutboundSecret:            strings.TrimSpace(ep.OutboundSigningSecret),
			DedupeWindowSec:           ep.IngressDedupeWindowSec,
			FilterEventTypes:          filterEvents,
			FilterRules:               ep.DeliveryFilterRules,
			CustomHeaders:             ep.CustomHeaders,
			RateLimitPerSec:           ep.RateLimitPerSec,
			RateLimitBurst:            ep.RateLimitBurst,
			CircuitBreakerThreshold:   ep.CircuitBreakerThreshold,
			CircuitBreakerCooldownSec: ep.CircuitBreakerCooldownSec,
			MaxRetries:                defaultMaxRetries,
			TimeoutMs:                 ep.DeliveryTimeoutMs,
			Active:                    active,
		}
	}
	return out, nil
}
