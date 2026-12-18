package main

import (
	"testing"
)

func TestIsBlockedHostFastParity(t *testing.T) {
	cases := []struct {
		host    string
		blocked bool
	}{
		{"", true},
		{"   ", true},
		{"localhost", true},
		{"LOCALHOST", true},
		{"127.0.0.1", true},
		{"0.0.0.0", true},
		{"10.0.0.1", true},
		{"10.255.255.255", true},
		{"172.16.0.1", true},
		{"172.24.5.1", true},
		{"172.31.255.255", true},
		{"172.15.0.1", false},
		{"172.32.0.1", false},
		{"192.168.1.10", true},
		{"169.254.169.254", true},
		{"100.64.0.1", true},
		{"100.127.255.254", true},
		{"198.18.0.1", true},
		{"198.19.255.254", true},
		{"::1", true},
		{"[::1]", true},
		{"fc00::1", true},
		{"fd12:3456::1", true},
		{"fe80::1", true},
		{"::ffff:127.0.0.1", true},
		{"::ffff:169.254.169.254", true},
		{"metadata.google.internal", true},
		{"REDIS.INTERNAL", true},
		{"service.local", true},
		{"webhooks.stripe-receiver.example.com", false},
		{"8.8.8.8", false},
		{"1.1.1.1", false},
		{"2606:4700:4700::1111", false},
	}

	for _, tc := range cases {
		got := isBlockedHost(tc.host)
		if got != tc.blocked {
			t.Errorf("isBlockedHost(%q) = %v, want %v", tc.host, got, tc.blocked)
		}
	}
}

func TestByteLevelFilterEdgeCases(t *testing.T) {
	payload := []byte(`{
		"type": "order.created",
		"items": [
			{"sku": "PRO-ANNUAL", "price": 99.5, "active": true},
			{"sku": "ADDON-1", "price": 10, "active": false}
		],
		"meta": {"note": "escaped \u0041 value", "nullable": null}
	}`)

	rules := &EndpointFilterRules{
		EventTypes: []string{"order.*"},
		Conditions: []EndpointFilterCondition{
			{Path: "items.0.sku", Op: "prefix", Value: "PRO-"},
			{Path: "items.0.price", Op: "gt", Value: 50},
			{Path: "items.0.active", Op: "eq", Value: true},
			{Path: "items.1.active", Op: "neq", Value: true},
			{Path: "meta.nullable", Op: "not_exists"},
			{Path: "meta.note", Op: "contains", Value: "escaped A"},
		},
	}
	if ok, reason := evaluateFilterRules(rules, nil, payload); !ok {
		t.Fatalf("expected all edge-case filter conditions to match, got %q", reason)
	}
}
