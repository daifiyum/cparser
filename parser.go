package cparser

import (
	"context"
	"fmt"

	"github.com/daifiyum/cparser/convert"
	O "github.com/daifiyum/cparser/outbounds"
	"github.com/daifiyum/cparser/structure"
	"github.com/goccy/go-yaml"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

// Config contains the proxy section of a Clash subscription.
// Other Clash configuration sections are ignored.
type Config struct {
	Proxies []map[string]any `yaml:"proxies"`
}

var (
	// ErrNoProxies reports that the Clash subscription contains no proxies.
	ErrNoProxies = E.New("no proxies found")
	// ErrNoSupportedProxies reports that the Clash subscription contains
	// proxies but none of them uses a supported protocol.
	ErrNoSupportedProxies = E.New("no supported proxies found")
)

// ParseClashSubscription converts supported Clash proxies into sing-box outbounds.
// Unsupported protocols are skipped. The context is currently unused.
func ParseClashSubscription(_ context.Context, content string) ([]option.Outbound, error) {
	var config Config
	err := yaml.Unmarshal([]byte(content), &config)
	if err != nil {
		return nil, E.Cause(err, "parse clash config")
	}

	decoder := structure.NewDecoder(structure.Option{TagName: "proxy", WeaklyTypedInput: true})

	var outbounds []option.Outbound
	for _, proxyMapping := range config.Proxies {
		proxyType, ok := proxyMapping["type"].(string)
		if !ok {
			return nil, fmt.Errorf("missing type")
		}

		proxyName, ok := proxyMapping["name"].(string)
		if !ok {
			return nil, fmt.Errorf("missing name")
		}

		var outbound option.Outbound
		outbound.Tag = proxyName
		switch proxyType {
		case "ss":
			ssOption := &O.ShadowSocksOption{}
			err = decoder.Decode(proxyMapping, ssOption)
			if err != nil {
				return nil, err
			}
			outbound.Type = C.TypeShadowsocks
			outbound.Options = &option.ShadowsocksOutboundOptions{
				ServerOptions: option.ServerOptions{
					Server:     ssOption.Server,
					ServerPort: uint16(ssOption.Port),
				},
				Password:      ssOption.Password,
				Method:        convert.ShadowsocksCipher(ssOption.Cipher),
				Plugin:        convert.PluginName(ssOption.Plugin),
				PluginOptions: convert.PluginOptions(ssOption.Plugin, ssOption.PluginOpts),
				Network:       convert.Networks(ssOption.UDP),
			}
		case "vmess":
			vmessOption := &O.VmessOption{}
			err = decoder.Decode(proxyMapping, vmessOption)
			if err != nil {
				return nil, err
			}
			outbound.Type = C.TypeVMess
			outbound.Options = &option.VMessOutboundOptions{
				ServerOptions: option.ServerOptions{
					Server:     vmessOption.Server,
					ServerPort: uint16(vmessOption.Port),
				},
				UUID:     vmessOption.UUID,
				Security: vmessOption.Cipher,
				AlterId:  vmessOption.AlterID,
				OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
					TLS: &option.OutboundTLSOptions{
						Enabled:    vmessOption.TLS,
						ServerName: vmessOption.ServerName,
						Insecure:   vmessOption.SkipCertVerify,
					},
				},
				Transport:      convert.Transport(vmessOption.Network, vmessOption.HTTPOpts, vmessOption.HTTP2Opts, vmessOption.GrpcOpts, vmessOption.WSOpts),
				Network:        convert.Networks(vmessOption.UDP),
				PacketEncoding: vmessOption.PacketEncoding,
			}
		case "trojan":
			trojanOption := &O.TrojanOption{}
			err = decoder.Decode(proxyMapping, trojanOption)
			if err != nil {
				return nil, err
			}
			outbound.Type = C.TypeTrojan
			outbound.Options = &option.TrojanOutboundOptions{
				ServerOptions: option.ServerOptions{
					Server:     trojanOption.Server,
					ServerPort: uint16(trojanOption.Port),
				},
				Password: trojanOption.Password,
				OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
					TLS: &option.OutboundTLSOptions{
						Enabled:    true,
						ALPN:       trojanOption.ALPN,
						ServerName: trojanOption.SNI,
						Insecure:   trojanOption.SkipCertVerify,
					},
				},
				Transport: convert.Transport(trojanOption.Network, O.HTTPOptions{}, O.HTTP2Options{}, trojanOption.GrpcOpts, trojanOption.WSOpts),
				Network:   convert.Networks(trojanOption.UDP),
			}
		case "hysteria":
			hysteriaOption := &O.HysteriaOption{}
			err = decoder.Decode(proxyMapping, hysteriaOption)
			if err != nil {
				return nil, err
			}
			up, err := convert.HysteriaBandwidth(hysteriaOption.Up)
			if err != nil {
				return nil, fmt.Errorf("proxy %q up: %w", proxyName, err)
			}
			down, err := convert.HysteriaBandwidth(hysteriaOption.Down)
			if err != nil {
				return nil, fmt.Errorf("proxy %q down: %w", proxyName, err)
			}
			outbound.Type = C.TypeHysteria
			outbound.Options = &option.HysteriaOutboundOptions{
				ServerOptions: option.ServerOptions{
					Server:     hysteriaOption.Server,
					ServerPort: uint16(hysteriaOption.Port),
				},
				Up:                  up,
				Down:                down,
				Obfs:                hysteriaOption.Obfs,
				AuthString:          hysteriaOption.AuthString,
				ReceiveWindowConn:   uint64(hysteriaOption.ReceiveWindowConn),
				ReceiveWindow:       uint64(hysteriaOption.ReceiveWindow),
				DisableMTUDiscovery: hysteriaOption.DisableMTUDiscovery,
				OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
					TLS: &option.OutboundTLSOptions{
						Enabled:    true,
						ALPN:       hysteriaOption.ALPN,
						ServerName: hysteriaOption.SNI,
						Insecure:   hysteriaOption.SkipCertVerify,
					},
				},
			}
		case "hysteria2":
			hysteria2Option := &O.Hysteria2Option{}
			err = decoder.Decode(proxyMapping, hysteria2Option)
			if err != nil {
				return nil, err
			}
			up, err := convert.Hysteria2Bandwidth(hysteria2Option.Up)
			if err != nil {
				return nil, fmt.Errorf("proxy %q up: %w", proxyName, err)
			}
			down, err := convert.Hysteria2Bandwidth(hysteria2Option.Down)
			if err != nil {
				return nil, fmt.Errorf("proxy %q down: %w", proxyName, err)
			}
			var obfs *option.Hysteria2Obfs
			if hysteria2Option.Obfs != "" {
				obfs = &option.Hysteria2Obfs{
					Type:     hysteria2Option.Obfs,
					Password: hysteria2Option.ObfsPassword,
				}
			}
			outbound.Type = C.TypeHysteria2
			outbound.Options = &option.Hysteria2OutboundOptions{
				ServerOptions: option.ServerOptions{
					Server:     hysteria2Option.Server,
					ServerPort: uint16(hysteria2Option.Port),
				},
				UpMbps:   up,
				DownMbps: down,
				Obfs:     obfs,
				Password: hysteria2Option.Password,
				OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
					TLS: &option.OutboundTLSOptions{
						Enabled:    true,
						ALPN:       hysteria2Option.ALPN,
						ServerName: hysteria2Option.SNI,
						Insecure:   hysteria2Option.SkipCertVerify,
					},
				},
			}
		case "vless":
			vlessOption := &O.VlessOption{}
			err = decoder.Decode(proxyMapping, vlessOption)
			if err != nil {
				return nil, err
			}
			outbound.Type = C.TypeVLESS
			outbound.Options = &option.VLESSOutboundOptions{
				ServerOptions: option.ServerOptions{
					Server:     vlessOption.Server,
					ServerPort: uint16(vlessOption.Port),
				},
				UUID:    vlessOption.UUID,
				Flow:    vlessOption.Flow,
				Network: convert.Networks(vlessOption.UDP),
				OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
					TLS: &option.OutboundTLSOptions{
						Enabled:    vlessOption.TLS,
						ALPN:       vlessOption.ALPN,
						ServerName: vlessOption.ServerName,
						Insecure:   vlessOption.SkipCertVerify,
						Reality: &option.OutboundRealityOptions{
							Enabled:   convert.RealityOptionsValid(vlessOption.RealityOpts),
							PublicKey: vlessOption.RealityOpts.PublicKey,
							ShortID:   vlessOption.RealityOpts.ShortID,
						},
						UTLS: &option.OutboundUTLSOptions{
							Enabled:     vlessOption.ClientFingerprint != "",
							Fingerprint: convert.UTLSFingerprint(vlessOption.ClientFingerprint),
						},
					},
				},
				Transport:      convert.Transport(vlessOption.Network, vlessOption.HTTPOpts, vlessOption.HTTP2Opts, vlessOption.GrpcOpts, vlessOption.WSOpts),
				PacketEncoding: convert.VLESSPacketEncoding(vlessOption.PacketEncoding),
			}
		case "anytls":
			anytlsOption := &O.AnyTLSOption{}
			err = decoder.Decode(proxyMapping, anytlsOption)
			if err != nil {
				return nil, err
			}

			outbound.Type = C.TypeAnyTLS
			outbound.Options = &option.AnyTLSOutboundOptions{
				ServerOptions: option.ServerOptions{
					Server:     anytlsOption.Server,
					ServerPort: uint16(anytlsOption.Port),
				},

				Password: anytlsOption.Password,

				OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
					TLS: &option.OutboundTLSOptions{
						Enabled: true,

						ServerName: anytlsOption.SNI,
						Insecure:   anytlsOption.SkipCertVerify,
						ALPN:       anytlsOption.ALPN,

						UTLS: &option.OutboundUTLSOptions{
							Enabled:     anytlsOption.ClientFingerprint != "",
							Fingerprint: convert.UTLSFingerprint(anytlsOption.ClientFingerprint),
						},
					},
				},
			}
		}

		// Filter unsupported protocols
		if outbound.Options != nil {
			outbounds = append(outbounds, outbound)
		}
	}
	if len(outbounds) > 0 {
		return outbounds, nil
	}
	if len(config.Proxies) == 0 {
		return nil, ErrNoProxies
	}
	return nil, ErrNoSupportedProxies
}
