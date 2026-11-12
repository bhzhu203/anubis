package internal

import "net/netip"

func ClampIP(addr netip.Addr) (netip.Prefix, bool) {
	return ClampIPPrefix(addr, 24, 48)
}

// ClampIPPrefix returns the network prefix containing addr using v4Bits for
// IPv4 addresses and v6Bits for IPv6 addresses. IPv4-mapped IPv6 addresses are
// treated as IPv4.
func ClampIPPrefix(addr netip.Addr, v4Bits, v6Bits int) (netip.Prefix, bool) {
	if !addr.IsValid() {
		return netip.Prefix{}, false
	}

	switch {
	case addr.Is4():
		return clampIPBits(addr, v4Bits, 32)

	case addr.Is4In6():
		return clampIPBits(addr.Unmap(), v4Bits, 32)

	case addr.Is6():
		return clampIPBits(addr, v6Bits, 128)

	default:
		return netip.Prefix{}, false
	}
}

func clampIPBits(addr netip.Addr, bits, maxBits int) (netip.Prefix, bool) {
	if bits < 0 || bits > maxBits {
		return netip.Prefix{}, false
	}

	result, err := addr.Prefix(bits)
	if err != nil {
		return netip.Prefix{}, false
	}

	return result, true
}
