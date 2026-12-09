//go:build linux

package iprd

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const linuxNetlinkAttrHeaderSize = 4

type linuxNetlinkAttr struct {
	typeID uint16
	value  []byte
}

func getPlatformVlanConfig(ifname string) (VlanConfig, error) {
	iface, err := net.InterfaceByName(ifname)
	if err != nil {
		return VlanConfig{}, err
	}

	rib, err := syscall.NetlinkRIB(unix.RTM_GETLINK, unix.AF_UNSPEC)
	if err != nil {
		return VlanConfig{}, err
	}
	messages, err := syscall.ParseNetlinkMessage(rib)
	if err != nil {
		return VlanConfig{}, err
	}

	for _, message := range messages {
		if message.Header.Type != unix.RTM_NEWLINK || len(message.Data) < unix.SizeofIfInfomsg {
			continue
		}
		index := int(int32(binary.NativeEndian.Uint32(message.Data[4:8])))
		if index != iface.Index {
			continue
		}

		tag, parentIndex, isVlan, err := parseLinuxVlanAttrs(message.Data[unix.SizeofIfInfomsg:])
		if err != nil || !isVlan {
			return VlanConfig{}, err
		}
		parent, err := net.InterfaceByIndex(parentIndex)
		if err != nil {
			return VlanConfig{}, err
		}
		return VlanConfig{Tag: tag, Parent: parent.Name}, nil
	}

	return VlanConfig{}, fmt.Errorf("interface %q missing from netlink response", ifname)
}

func parseLinuxVlanAttrs(data []byte) (tag uint16, parentIndex int, isVlan bool, err error) {
	attrs, err := parseLinuxNetlinkAttrs(data)
	if err != nil {
		return 0, 0, false, err
	}

	var linkInfo []byte
	for _, attr := range attrs {
		switch attr.typeID {
		case unix.IFLA_LINK:
			if len(attr.value) < 4 {
				return 0, 0, false, fmt.Errorf("invalid IFLA_LINK attribute")
			}
			parentIndex = int(binary.NativeEndian.Uint32(attr.value[:4]))
		case unix.IFLA_LINKINFO:
			linkInfo = attr.value
		}
	}
	if linkInfo == nil {
		return 0, 0, false, nil
	}

	infoAttrs, err := parseLinuxNetlinkAttrs(linkInfo)
	if err != nil {
		return 0, 0, false, err
	}
	var kind string
	var infoData []byte
	for _, attr := range infoAttrs {
		switch attr.typeID {
		case unix.IFLA_INFO_KIND:
			kind = strings.TrimRight(string(attr.value), "\x00")
		case unix.IFLA_INFO_DATA:
			infoData = attr.value
		}
	}
	if kind != "vlan" {
		return 0, 0, false, nil
	}
	if parentIndex <= 0 || infoData == nil {
		return 0, 0, false, fmt.Errorf("incomplete VLAN link information")
	}

	vlanAttrs, err := parseLinuxNetlinkAttrs(infoData)
	if err != nil {
		return 0, 0, false, err
	}
	for _, attr := range vlanAttrs {
		if attr.typeID == unix.IFLA_VLAN_ID {
			if len(attr.value) < 2 {
				return 0, 0, false, fmt.Errorf("invalid IFLA_VLAN_ID attribute")
			}
			return binary.NativeEndian.Uint16(attr.value[:2]), parentIndex, true, nil
		}
	}
	return 0, 0, false, fmt.Errorf("VLAN ID missing from link information")
}

func parseLinuxNetlinkAttrs(data []byte) ([]linuxNetlinkAttr, error) {
	var attrs []linuxNetlinkAttr
	for len(data) >= linuxNetlinkAttrHeaderSize {
		length := int(binary.NativeEndian.Uint16(data[:2]))
		if length < linuxNetlinkAttrHeaderSize || length > len(data) {
			return nil, fmt.Errorf("invalid netlink attribute length %d", length)
		}
		typeID := binary.NativeEndian.Uint16(data[2:4]) & 0x3fff
		attrs = append(attrs, linuxNetlinkAttr{
			typeID: typeID,
			value:  data[linuxNetlinkAttrHeaderSize:length],
		})

		alignedLength := (length + unix.RTA_ALIGNTO - 1) &^ (unix.RTA_ALIGNTO - 1)
		if alignedLength > len(data) {
			return nil, fmt.Errorf("truncated netlink attribute padding")
		}
		data = data[alignedLength:]
	}
	if len(data) != 0 {
		return nil, fmt.Errorf("trailing netlink attribute data")
	}
	return attrs, nil
}
