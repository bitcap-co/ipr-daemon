//go:build windows

package iprd

import (
	"fmt"
	"net"
	"strings"
	"unsafe"

	"github.com/gopacket/gopacket/pcap"
	"golang.org/x/sys/windows"
)

// getWin32FriendlyName resolves a pcap interface name of the form "\Device\NPF_{GUID}" using GetAdaptersAddresses.
// Returns the friendly name of the adapter matching the given GUID or an error if no match is found.
// https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getadaptersaddresses
func getWin32FriendlyName(name string) (string, error) {
	// extract GUID from pcap device name
	guid := strings.TrimPrefix(name, "\\Device\\NPF_")

	// we first call windows.GetAdapterAddresses to determine the required buffer size
	var l uint32
	err := windows.GetAdaptersAddresses(windows.AF_INET, 0, 0, nil, &l)
	if err != windows.ERROR_BUFFER_OVERFLOW {
		return "", fmt.Errorf("getadaptersaddresses: %s\n", err)
	}

	// now that we have the buffer size l, make our final call to get all adapter addresses
	buf := make([]byte, l)
	addrs := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
	if err = windows.GetAdaptersAddresses(windows.AF_INET, 0, 0, addrs, &l); err != nil {
		return "", fmt.Errorf("getadaptersaddresses: %s\n", err)
	}

	// loop through our addrs and return the FriendlyName of adapter a matching our extracted GUID
	for a := addrs; a != nil; a = a.Next {
		adapterName := windows.BytePtrToString(a.AdapterName)
		if strings.EqualFold(adapterName, guid) {
			return windows.UTF16PtrToString(a.FriendlyName), nil
		}
	}
	return "", fmt.Errorf("failed to get friendly name for %s", name)
}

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
		// resolve the "friendly" name of the interface using GetAdaptersAddresses() from win32 api
		friendlyName, err := getWin32FriendlyName(dev.Name)
		if err != nil {
			continue
		}
		// resolve the friendly name of the interface with std net
		netDev, err := net.InterfaceByName(friendlyName)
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

		// FIXME: get platform-specific VLAN configuration
		vlan := VlanConfig{}

		interfaces = append(interfaces, IPRInterface{
			Index:        netDev.Index,
			Name:         dev.Name,
			FriendlyName: friendlyName,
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
