package hookguard

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type APIError struct {
	Status int
	Code   string
	Msg    string
}

func (e *APIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("hookguard API %d (%s): %s", e.Status, e.Code, e.Msg)
	}
	return fmt.Sprintf("hookguard API %d: %s", e.Status, e.Msg)
}

type Client struct {
	ManagementURL string
	IngressURL    string
	APIKey        string
	HTTPClient    *http.Client
}

func NewClient(managementURL, apiKey string) *Client {
	return &Client{
		ManagementURL: strings.TrimRight(managementURL, "/"),
		IngressURL:    "http://localhost:8080",
		APIKey:        strings.TrimSpace(apiKey),
		HTTPClient:    &http.Client{Timeout: 20 * time.Second},
	}
}

type Endpoint struct {
	ID                               string   `json:"id"`
	Slug                             string   `json:"slug"`
	TargetURL                        string   `json:"target_url"`
	FanoutTargetURLs                 []string `json:"fanout_target_urls,omitempty"`
	FanoutTargetCount                int      `json:"fanout_target_count,omitempty"`
	IsActive                         bool     `json:"is_active"`
	HMACEnabled                      bool     `json:"hmac_enabled"`
	IngressProvider                  string   `json:"ingress_provider,omitempty"`
	IngressTimestampToleranceSec     int      `json:"ingress_timestamp_tolerance_sec,omitempty"`
	OutboundSigningEnabled           bool     `json:"outbound_signing_enabled,omitempty"`
	IngressSignatureHeader           *string  `json:"ingress_signature_header"`
	DeliveryCircuitBreakerThreshold  int      `json:"delivery_circuit_breaker_threshold,omitempty"`
	DeliveryCircuitBreakerOpenSecond int      `json:"delivery_circuit_breaker_open_seconds,omitempty"`
	CreatedAt                        string   `json:"created_at"`
}

type CreateEndpointRequest struct {
	TargetURL                      string   `json:"target_url"`
	FanoutTargetURLs               []string `json:"fanout_target_urls,omitempty"`
	IngressProvider                string   `json:"ingress_provider,omitempty"`
	IngressTimestampToleranceSec   int      `json:"ingress_timestamp_tolerance_sec,omitempty"`
	IngressHMACSecret              string   `json:"ingress_hmac_secret,omitempty"`
	IngressSignatureHeader         string   `json:"ingress_signature_header,omitempty"`
	OutboundSigningSecret          string   `json:"outbound_signing_secret,omitempty"`
	DeliveryCircuitBreakerThresh   int      `json:"delivery_circuit_breaker_threshold,omitempty"`
	DeliveryCircuitBreakerOpenSecs int      `json:"delivery_circuit_breaker_open_seconds,omitempty"`
}

type UpdateEndpointRequest struct {
	TargetURL             *string  `json:"target_url,omitempty"`
	IsActive              *bool    `json:"is_active,omitempty"`
	IngressProvider       *string  `json:"ingress_provider,omitempty"`
	OutboundSigningSecret *string  `json:"outbound_signing_secret,omitempty"`
	FanoutTargetURLs      []string `json:"fanout_target_urls,omitempty"`
}

type QueuedDelivery struct {
	Message    string `json:"message"`
	DeliveryID string `json:"delivery_id"`
	Status     string `json:"status"`
	EventID    string `json:"event_id,omitempty"`
}

type DLQDiagnosis struct {
	Provider     string `json:"provider"`
	Model        string `json:"model"`
	DeliveryID   string `json:"delivery_id"`
	EventID      string `json:"event_id"`
	EndpointSlug string `json:"endpoint_slug"`
	Diagnosis    struct {
		Category         string   `json:"category"`
		Severity         string   `json:"severity"`
		Summary          string   `json:"summary"`
		RootCause        string   `json:"root_cause"`
		SafeToReplay     bool     `json:"safe_to_replay"`
		ReplayGuidance   string   `json:"replay_guidance"`
		RemediationSteps []string `json:"remediation_steps"`
	} `json:"diagnosis"`
}

func (c *Client) doJSON(ctx context.Context, baseURL, method, path string, query url.Values, body any, out any) error {
	fullURL := strings.TrimRight(baseURL, "/") + path
	if len(query) > 0 {
		fullURL += "?" + query.Encode()
	}
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
	}
	httpClient := c.HTTPClient
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := &APIError{Status: resp.StatusCode, Msg: strings.TrimSpace(string(respBytes))}
		var parsed struct {
			Error string `json:"error"`
			Code  string `json:"code"`
		}
		if json.Unmarshal(respBytes, &parsed) == nil && parsed.Error != "" {
			apiErr.Msg = parsed.Error
			apiErr.Code = parsed.Code
		}
		return apiErr
	}
	if out != nil && len(respBytes) > 0 {
		return json.Unmarshal(respBytes, out)
	}
	return nil
}

func (c *Client) ListEndpoints(ctx context.Context) ([]Endpoint, error) {
	var out []Endpoint
	err := c.doJSON(ctx, c.ManagementURL, http.MethodGet, "/api/endpoints", nil, nil, &out)
	return out, err
}

func (c *Client) GetEndpoint(ctx context.Context, endpointID string) (Endpoint, error) {
	var out Endpoint
	err := c.doJSON(ctx, c.ManagementURL, http.MethodGet, "/api/endpoints/"+url.PathEscape(endpointID), nil, nil, &out)
	return out, err
}

func (c *Client) CreateEndpoint(ctx context.Context, req CreateEndpointRequest) (Endpoint, error) {
	var out Endpoint
	err := c.doJSON(ctx, c.ManagementURL, http.MethodPost, "/api/endpoints", nil, req, &out)
	return out, err
}

func (c *Client) UpdateEndpoint(ctx context.Context, endpointID string, req UpdateEndpointRequest) (Endpoint, error) {
	var out Endpoint
	err := c.doJSON(ctx, c.ManagementURL, http.MethodPatch, "/api/endpoints/"+url.PathEscape(endpointID), nil, req, &out)
	return out, err
}

func (c *Client) DeleteEndpoint(ctx context.Context, endpointID string) error {
	return c.doJSON(ctx, c.ManagementURL, http.MethodDelete, "/api/endpoints/"+url.PathEscape(endpointID), nil, nil, nil)
}

func (c *Client) ReplayDelivery(ctx context.Context, deliveryID string) (QueuedDelivery, error) {
	var out QueuedDelivery
	err := c.doJSON(ctx, c.ManagementURL, http.MethodPost, "/api/v1/deliveries/"+url.PathEscape(deliveryID)+"/replay", nil, nil, &out)
	return out, err
}

func (c *Client) DiagnoseDLQ(ctx context.Context, deliveryID string, mode string) (DLQDiagnosis, error) {
	var out DLQDiagnosis
	body := map[string]string{"delivery_id": deliveryID}
	if mode != "" {
		body["mode"] = mode
	}
	err := c.doJSON(ctx, c.ManagementURL, http.MethodPost, "/api/dlq/diagnose", nil, body, &out)
	return out, err
}
