//go:build linux

package iprd

func getPlatformVlanConfig(ifname string) (VlanConfig, error) {
	return VlanConfig{}, nil
}
