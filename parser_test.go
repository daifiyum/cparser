package cparser

import (
	"context"
	"errors"
	"testing"
)

func TestParseClashSubscriptionNoProxies(t *testing.T) {
	for _, source := range []string{"", "proxies: []\n", "rules:\n  - MATCH,DIRECT\n"} {
		_, err := ParseClashSubscription(context.Background(), source)
		if !errors.Is(err, ErrNoProxies) {
			t.Fatalf("source %q: got %v, want ErrNoProxies", source, err)
		}
	}
}

func TestParseClashSubscriptionNoSupportedProxies(t *testing.T) {
	const source = `proxies:
  - {name: unsupported, type: ssr, server: example.org, port: 443}
`
	_, err := ParseClashSubscription(context.Background(), source)
	if !errors.Is(err, ErrNoSupportedProxies) {
		t.Fatalf("got %v, want ErrNoSupportedProxies", err)
	}
}

func TestParseClashSubscriptionSupportedProxy(t *testing.T) {
	const source = `proxies:
  - {name: node, type: ss, server: example.org, port: 8388, cipher: aes-128-gcm, password: secret}
`
	outbounds, err := ParseClashSubscription(context.Background(), source)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(outbounds) != 1 || outbounds[0].Tag != "node" {
		t.Fatalf("unexpected outbounds: %+v", outbounds)
	}
}
