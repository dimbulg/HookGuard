package signing

import (
	"encoding/base64"
	"testing"
	"time"
)

func TestSignAndVerifyRoundTrip_AllProviders(t *testing.T) {
	now := time.Unix(1750000000, 0).UTC()
	rawKey := []byte("0123456789abcdef0123456789abcdef")
	whsec := "whsec_" + base64.StdEncoding.EncodeToString(rawKey)

	cases := []struct {
		provider string
		secret   string
	}{
		{ProviderGeneric, "generic-secret"},
		{ProviderStripe, "whsec_stripe_demo"},
		{ProviderGitHub, "github-secret"},
		{ProviderShopify, "shpss_demo"},
		{ProviderSlack, "slack-signing-secret"},
		{ProviderStandardWebhooks, whsec},
		{ProviderLinear, "lin_wh_secret"},
		{ProviderDiscord, "discord-dev-seed"},
		{ProviderPaddle, "pdl_test_key"},
		{ProviderTwitch, "twitch_test_key"},
		{ProviderGitLab, "gitlab_test_tok"},
		{ProviderSentry, "sentry_test_key"},
		{ProviderAgent, "agent-secret"},
	}

	for _, tc := range cases {
		t.Run(tc.provider, func(t *testing.T) {
			payload := SamplePayload(tc.provider, now)
			signed, err := SignRequest(tc.provider, tc.secret, payload, now)
			if err != nil {
				t.Fatalf("SignRequest failed: %v", err)
			}

			res := VerifyRequest(tc.provider, tc.secret, signed.Headers, signed.Payload, now, 5*time.Minute)
			if !res.Valid {
				t.Fatalf("expected valid verification for %s, got %+v", tc.provider, res)
			}

			if tc.provider != ProviderGitLab {
				bad := VerifyRequest(tc.provider, tc.secret, signed.Headers, []byte(`{"tampered":true}`), now, 5*time.Minute)
				if bad.Valid {
					t.Fatalf("expected tampered payload to fail verification for %s", tc.provider)
				}
			}
		})
	}
}
