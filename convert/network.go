package convert

import (
	"github.com/sagernet/sing-box/option"
	N "github.com/sagernet/sing/common/network"
)

func Networks(udpEnabled bool) option.NetworkList {
	if !udpEnabled {
		return N.NetworkTCP
	}
	return ""
}
