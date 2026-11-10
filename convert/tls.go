package convert

import O "github.com/daifiyum/cparser/outbounds"

// Preserve supported fingerprints and use Chrome for unsupported Clash values.
func UTLSFingerprint(fingerprint string) string {
	switch fingerprint {
	case "", "chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random", "randomized":
		return fingerprint
	default:
		return "chrome"
	}
}

func RealityOptionsValid(opts O.RealityOptions) bool {
	return opts.PublicKey != "" && opts.ShortID != ""
}
