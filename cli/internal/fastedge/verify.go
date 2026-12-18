package fastedge

import (
	"time"

	"github.com/dimbulg/HookGuard/cli/internal/signing"
)

// VerifyRequest cryptographically verifies a fastedge.Request against a
// precompiled signing.Verifier with zero heap allocations.
func VerifyRequest(v *signing.Verifier, req *Request, now time.Time) signing.VerifyResult {
	if v == nil || !v.HasSecret() {
		return signing.VerifyResult{Valid: true, Reason: "unconfigured", Details: "No signing secret configured"}
	}
	rawSig := req.HeaderString(v.CanonicalHeader())
	tsKey, idKey := v.SecondaryHeaders()
	var tsRaw, msgID string
	if tsKey != "" {
		tsRaw = req.HeaderString(tsKey)
	}
	if idKey != "" {
		msgID = req.HeaderString(idKey)
	}
	return v.VerifyFast(rawSig, tsRaw, msgID, req.Body, now)
}
