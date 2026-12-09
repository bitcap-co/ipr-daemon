package iprd

import (
	"errors"
	"fmt"
	"net"
	"regexp"
)

var (
	errNoValidInterfaces     = errors.New("no valid interfaces to listen on")
	errInterfaceNotFound     = errors.New("interface not found")
	errInvalidInterfaceName  = errors.New("invalid interface name")
	errInvalidInterfaceIndex = errors.New("invalid interface index")

	lanDescRegex = regexp.MustCompile(`(?i)^lan`)
)

// VlanConfig holds the VLAN configuration for an interface.
type VlanConfig struct {
	Parent string
	Tag    uint16
}

// IPRInterface describes an private network interface that is suitable for IP report listening.
type IPRInterface struct {
	Index        int
	Name         string
	FriendlyName string
	Description  string
	IPv4         net.IP
	HardwareAddr net.HardwareAddr
	Flags        net.Flags
	Vlan         VlanConfig
}

// IPAddr returns the IPv4 address as a string.
func (i *IPRInterface) IPAddr() string {
	return i.IPv4.String()
}

// MACAddr returns the HardwareAddr as a string.
func (i *IPRInterface) MACAddr() string {
	return i.HardwareAddr.String()
}

// Network returns the leading two octets of the IPv4 address.
func (i *IPRInterface) Network() string {
	return fmt.Sprintf("%d.%d", i.IPv4[0], i.IPv4[1])
}

// IsUp returns true if the interface is marked as UP.
func (i *IPRInterface) IsUp() bool {
	return i.Flags&net.FlagUp != 0
}

// IsLan returns true if the interface is marked as a LAN interface.
// The interface's description is used to denote whether the interface is a
// LAN interface (i.e., starts with case-insensive "lan").
func (i *IPRInterface) IsLan() bool {
	if i.Description == "" {
		return false
	}
	return lanDescRegex.MatchString(i.Description)
}

// IsVlan returns true if the interface is a VLAN interface.
func (i *IPRInterface) IsVlan() bool {
	return i.Vlan.Tag != 0
}

// IsVlanOf returns true if the interface is a VLAN of the given parent interface name.
func (i *IPRInterface) IsVlanOf(parent string) bool {
	if i == nil || !i.IsVlan() {
		return false
	}
	return i.Vlan.Parent == parent
}

// String returns a human-readable string representation of the interface.
func (i IPRInterface) String() string {
	vlan := "false"
	if i.IsVlan() {
		vlan = fmt.Sprintf("%d (%s)", i.Vlan.Tag, i.Vlan.Parent)
	}
	return fmt.Sprintf("%d: %s (%s) Desc:\"%s\"\n   Hardware:%s\n   IPv4:%s\n   Vlan:%s",
		i.Index, i.FriendlyName, i.Name, i.Description, i.HardwareAddr, i.IPv4, vlan)
}

// GetInterfaceByName returns the IPRInterface with the given name.
func GetInterfaceByName(name string) (*IPRInterface, error) {
	if name == "" {
		return nil, errInvalidInterfaceName
	}
	ifaces, err := GetInterfaces()
	if err != nil {
		return nil, err
	}
	for _, iface := range ifaces {
		if name == iface.Name || name == iface.FriendlyName {
			return &iface, nil
		}
	}
	return nil, errInterfaceNotFound
}

// GetInterfaceByIndex returns the IPRInterface with the given index.
func GetInterfaceByIndex(index int) (*IPRInterface, error) {
	if index <= 0 {
		return nil, errInvalidInterfaceIndex
	}
	ifaces, err := GetInterfaces()
	if err != nil {
		return nil, err
	}
	for _, iface := range ifaces {
		if index == iface.Index {
			return &iface, nil
		}
	}
	return nil, errInterfaceNotFound
}

// GetLANInterface returns the first IPRInterface marked as a LAN interface, if any.
// Uses IsLan() method
func GetLANInterface() (*IPRInterface, error) {
	ifaces, err := GetInterfaces()
	if err != nil {
		return nil, err
	}
	lans, err := selectLANInterfaces(ifaces, true)
	if err != nil {
		return nil, err
	}
	return lans[0], nil
}

// FindAllLANInterfaces returns a list of all detected "physical" LAN IPRInterfaces, if any.
// NOTE: A LAN interface in this case is if IsLan() OR is not a VLAN.
// Returns an error if no valid LAN interfaces are found.
func FindAllLANInterfaces() ([]*IPRInterface, error) {
	ifaces, err := GetInterfaces()
	if err != nil {
		return nil, err
	}
	return selectLANInterfaces(ifaces, false)
}

func selectLANInterfaces(ifaces []IPRInterface, explicit bool) ([]*IPRInterface, error) {
	var lans []*IPRInterface
	for i := range ifaces {
		iface := &ifaces[i]
		if iface.IsLan() || (!explicit && !iface.IsVlan()) {
			lans = append(lans, iface)
			if explicit {
				break
			}
		}
	}
	if len(lans) == 0 {
		if explicit {
			return nil, errInterfaceNotFound
		}
		return nil, errNoValidInterfaces
	}
	return lans, nil
}

// GetVlanInterfaces returns a list of IPRInterfaces that are VLANs of the given parent interface name.
// Returns an error if no valid VLANs are found.
func GetVlanInterfaces(name string) ([]*IPRInterface, error) {
	if name == "" {
		return nil, errInvalidInterfaceName
	}
	ifaces, err := GetInterfaces()
	if err != nil {
		return nil, err
	}
	vlans := make([]*IPRInterface, 0)
	for _, iface := range ifaces {
		if iface.IsVlanOf(name) {
			vlans = append(vlans, &iface)
		}
	}
	if len(vlans) == 0 {
		return nil, errNoValidInterfaces
	}
	return vlans, nil
}
