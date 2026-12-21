package lib

import (
	"net/http"
	"net/netip"

	"github.com/TecharoHQ/anubis/internal"
	"github.com/TecharoHQ/anubis/lib/challenge"
)

type bindingVerdict struct {
	SkipReason      string
	UAMismatch      bool
	IPMismatch      bool
	ASNMismatch     bool
	MetadataMissing bool
}

func (v *bindingVerdict) skip(reason string) {
	v.MetadataMissing = true
	if v.SkipReason == "" {
		v.SkipReason = reason
	}
}

func (s *Server) checkChallengeBinding(chall *challenge.Challenge, r *http.Request) bindingVerdict {
	verdict := bindingVerdict{}

	binding := s.policy.PassChallenge.GetBinding()
	if binding == nil {
		return verdict
	}

	if chall == nil || chall.Metadata == nil {
		verdict.skip("binding_metadata_missing")
		return verdict
	}

	if binding.GetCheckUserAgent() {
		original := chall.Metadata["User-Agent"]
		current := r.Header.Get("User-Agent")

		switch {
		case original == "" || current == "":
			verdict.skip("binding_user_agent_missing")
		case original != current:
			verdict.UAMismatch = true
		}
	}

	if binding.GetCheckIP() {
		original := chall.Metadata["X-Real-IP"]
		current := r.Header.Get("X-Real-IP")

		if original == "" || current == "" {
			verdict.skip("binding_ip_missing")
			return verdict
		}

		originalAddr, originalErr := netip.ParseAddr(original)
		currentAddr, currentErr := netip.ParseAddr(current)
		if originalErr != nil || currentErr != nil {
			verdict.skip("binding_ip_invalid")
			return verdict
		}

		originalAddr = originalAddr.Unmap()
		currentAddr = currentAddr.Unmap()

		if originalAddr.Is4() != currentAddr.Is4() {
			verdict.IPMismatch = true
			return verdict
		}

		originalPrefix, originalOK := internal.ClampIPPrefix(originalAddr, binding.GetIPv4Prefix(), binding.GetIPv6Prefix())
		currentPrefix, currentOK := internal.ClampIPPrefix(currentAddr, binding.GetIPv4Prefix(), binding.GetIPv6Prefix())
		if !originalOK || !currentOK {
			verdict.skip("binding_ip_invalid")
			return verdict
		}

		if originalPrefix != currentPrefix {
			verdict.IPMismatch = true
		}
	}

	if binding.GetCheckASN() {
		original := chall.Metadata["ASN"]
		current, _ := asnFromContext(r.Context())

		if original == "" || current == "" {
			verdict.skip("binding_asn_missing")
			return verdict
		}

		if original != current {
			verdict.ASNMismatch = true
		}
	}

	return verdict
}
