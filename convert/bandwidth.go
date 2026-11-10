package convert

import (
	"fmt"
	"math/bits"
	"regexp"
	"strconv"

	"github.com/sagernet/sing/common/byteformats"
)

const bytesPerMbps = 125_000

var clashBandwidthPattern = regexp.MustCompile(`^(\d+)\s*([KMGT]?)([Bb])ps$`)

// clashBandwidthBytes follows mihomo's units, including integer Mbps defaults
// and truncation of bits to whole bytes. Reject overflow instead of wrapping.
func clashBandwidthBytes(value string) (uint64, error) {
	number, multiplier, divisor := value, uint64(bytesPerMbps), uint64(1)
	if match := clashBandwidthPattern.FindStringSubmatch(value); match != nil {
		number = match[1]
		multiplier = 1
		switch match[2] {
		case "K":
			multiplier = 1_000
		case "M":
			multiplier = 1_000_000
		case "G":
			multiplier = 1_000_000_000
		case "T":
			multiplier = 1_000_000_000_000
		}
		if match[3] == "b" {
			divisor = 8
		}
	} else {
		// A bare value must be an unsigned decimal integer.
		if number == "" {
			return 0, fmt.Errorf("missing bandwidth")
		}
		for _, c := range number {
			if c < '0' || c > '9' {
				return 0, fmt.Errorf("invalid bandwidth %q", value)
			}
		}
	}
	n, err := strconv.ParseUint(number, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid bandwidth %q: %w", value, err)
	}
	hi, lo := bits.Mul64(n, multiplier)
	if hi >= divisor {
		return 0, fmt.Errorf("bandwidth %q overflows bytes per second", value)
	}
	result, _ := bits.Div64(hi, lo, divisor)
	return result, nil
}

func HysteriaBandwidth(value string) (*byteformats.NetworkBytesCompat, error) {
	n, err := clashBandwidthBytes(value)
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, fmt.Errorf("bandwidth %q must be positive", value)
	}
	// Normalize to Bps, which sing-box accepts even when its bps unit is missing.
	var bandwidth byteformats.NetworkBytesCompat
	if err := bandwidth.UnmarshalJSON([]byte(strconv.Quote(strconv.FormatUint(n, 10) + " Bps"))); err != nil {
		return nil, fmt.Errorf("bandwidth %q cannot be represented by sing-box: %w", value, err)
	}
	return &bandwidth, nil
}

func Hysteria2Bandwidth(value string) (int, error) {
	if value == "" {
		return 0, nil // Omitted Hysteria2 bandwidth keeps automatic congestion control.
	}
	n, err := clashBandwidthBytes(value)
	if err != nil {
		return 0, err
	}
	if n == 0 {
		// Positive bps values below one byte/s were truncated by the parser.
		for _, c := range value {
			if c >= '1' && c <= '9' {
				return 1, nil
			}
		}
		return 0, nil
	}
	mbps := n / bytesPerMbps
	// Round to nearest Mbps, with ties upward, without overflowing n.
	if n%bytesPerMbps >= bytesPerMbps/2 {
		mbps++
	}
	if mbps == 0 {
		mbps = 1 // A positive speed must not accidentally enable BBR.
	}
	if mbps > uint64(int(^uint(0)>>1))/bytesPerMbps {
		return 0, fmt.Errorf("bandwidth %q overflows sing-box Mbps conversion", value)
	}
	return int(mbps), nil
}
