//go:build linux

package iprd

import (
	"encoding/binary"
	"testing"

	"golang.org/x/sys/unix"
)

func TestLinuxVlanConfigIgnoresNonVlanInterface(t *testing.T) {
	config, err := getPlatformVlanConfig("lo")
	if err != nil {
		t.Fatal(err)
	}
	if config != (VlanConfig{}) {
		t.Fatalf("loopback VLAN config = %+v, want empty config", config)
	}
}

func TestParseLinuxVlanAttrs(t *testing.T) {
	const (
		wantTag         = 321
		wantParentIndex = 7
	)

	vlanID := make([]byte, 2)
	binary.NativeEndian.PutUint16(vlanID, wantTag)
	infoData := makeLinuxNetlinkAttr(unix.IFLA_VLAN_ID, vlanID, false)
	linkInfo := append(
		makeLinuxNetlinkAttr(unix.IFLA_INFO_KIND, []byte("vlan\x00"), false),
		makeLinuxNetlinkAttr(unix.IFLA_INFO_DATA, infoData, true)...,
	)
	parent := make([]byte, 4)
	binary.NativeEndian.PutUint32(parent, wantParentIndex)
	attrs := append(
		makeLinuxNetlinkAttr(unix.IFLA_LINK, parent, false),
		makeLinuxNetlinkAttr(unix.IFLA_LINKINFO, linkInfo, true)...,
	)

	tag, parentIndex, isVlan, err := parseLinuxVlanAttrs(attrs)
	if err != nil {
		t.Fatal(err)
	}
	if !isVlan {
		t.Fatal("parseLinuxVlanAttrs reported a VLAN as a non-VLAN interface")
	}
	if tag != wantTag {
		t.Errorf("tag = %d, want %d", tag, wantTag)
	}
	if parentIndex != wantParentIndex {
		t.Errorf("parent index = %d, want %d", parentIndex, wantParentIndex)
	}
}

func TestParseLinuxVlanAttrsRejectsNonVlanLink(t *testing.T) {
	linkInfo := makeLinuxNetlinkAttr(unix.IFLA_INFO_KIND, []byte("bridge\x00"), false)
	attrs := makeLinuxNetlinkAttr(unix.IFLA_LINKINFO, linkInfo, true)

	_, _, isVlan, err := parseLinuxVlanAttrs(attrs)
	if err != nil {
		t.Fatal(err)
	}
	if isVlan {
		t.Fatal("parseLinuxVlanAttrs reported a bridge as a VLAN interface")
	}
}

func TestParseLinuxNetlinkAttrsRejectsInvalidLength(t *testing.T) {
	data := make([]byte, linuxNetlinkAttrHeaderSize)
	binary.NativeEndian.PutUint16(data[:2], linuxNetlinkAttrHeaderSize-1)

	if _, err := parseLinuxNetlinkAttrs(data); err == nil {
		t.Fatal("parseLinuxNetlinkAttrs accepted an invalid attribute length")
	}
}

func makeLinuxNetlinkAttr(typeID uint16, value []byte, nested bool) []byte {
	length := linuxNetlinkAttrHeaderSize + len(value)
	alignedLength := (length + unix.RTA_ALIGNTO - 1) &^ (unix.RTA_ALIGNTO - 1)
	attr := make([]byte, alignedLength)
	binary.NativeEndian.PutUint16(attr[:2], uint16(length))
	if nested {
		typeID |= unix.NLA_F_NESTED
	}
	binary.NativeEndian.PutUint16(attr[2:4], typeID)
	copy(attr[linuxNetlinkAttrHeaderSize:], value)
	return attr
}
