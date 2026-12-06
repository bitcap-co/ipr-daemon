//go:build linux || darwin || freebsd

package iprd

import (
	"fmt"
	"net"

	"github.com/gopacket/gopacket/pcap"
)

// GetInterfaces returns a list of all available IPRInterfaces suitable for IP report listening.
// Returns an error if no valid interfaces are found.
func GetInterfaces() ([]IPRInterface, error) {
	interfaces := make([]IPRInterface, 0)

	// find all available interfaces using libpcap.
	devs, err := pcap.FindAllDevs()
	if err != nil {
		return nil, fmt.Errorf("failed to get interfaces: %w", err)
	}

	for _, dev := range devs {
		// resolve dev name with std net
		netDev, err := net.InterfaceByName(dev.Name)
		if err != nil {
			continue
		}
		// skip interfaces that are not already active or don't support broadcast
		if netDev.Flags&net.FlagRunning == 0 || netDev.Flags&net.FlagBroadcast == 0 {
			continue
		}

		// return the first private/LAN IPv4 address on the interface
		ipv4 := func(i pcap.Interface) net.IP {
			for _, addr := range i.Addresses {
				if addr.IP != nil && addr.IP.To4() != nil && addr.IP.IsPrivate() {
					return addr.IP.To4()
				}
			}
			return nil
		}(dev)
		// skip interfaces that don't have a private/LAN IPv4 address
		if ipv4 == nil {
			continue
		}

		// get platform-specific VLAN configuration (best effort)
		vlan, _ := getPlatformVlanConfig(dev.Name)

		interfaces = append(interfaces, IPRInterface{
			Index:        netDev.Index,
			Name:         dev.Name,
			FriendlyName: dev.Name,
			Description:  dev.Description,
			IPv4:         ipv4,
			HardwareAddr: netDev.HardwareAddr,
			Flags:        netDev.Flags,
			Vlan:         vlan,
		})
	}
	if len(interfaces) == 0 {
		return nil, errNoValidInterfaces
	}
	return interfaces, nil
}
