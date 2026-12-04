//go:build freebsd || darwin

package iprd

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

const ifreqDataSize = 16

/*
	struct ifreq {
		char ifr_name[IFNAMSIZ];
		union {
			...
			caddr_t	ifru_data;
			...
		} ifr_ifru;

bsdIfReq represents the BSD ifreq kernel ABI structure as a 32 byte struct,
targeting the ifru_data field. Its union is at offset 0x10 (16 bytes).
Explicit padding is used to ensure it is aligned for 32-bit and 64-bit architectures.
*/
type bsdIfReq struct {
	Name [unix.IFNAMSIZ]byte
	Data unsafe.Pointer
	_    [ifreqDataSize - unsafe.Sizeof(uintptr(0))]byte
}

func getPlatformVlanConfig(ifname string) (VlanConfig, error) {
	if ifname == "" {
		return VlanConfig{}, fmt.Errorf("interface name empty")
	}
	if len(ifname) >= unix.IFNAMSIZ {
		return VlanConfig{}, fmt.Errorf("interface name too long")
	}

	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return VlanConfig{}, err
	}
	defer unix.Close(fd)

	var vlanReq bsdVlanReq
	var ifreq bsdIfReq
	// Create ifreq structure
	copy(ifreq.Name[:], ifname)
	ifreq.Data = unsafe.Pointer(&vlanReq)

	_, _, errno := unix.Syscall(
		unix.SYS_IOCTL,
		uintptr(fd),
		uintptr(bsdGetVlanRequest),
		uintptr(unsafe.Pointer(&ifreq)),
	)
	// Keep references to vlanReq and ifreq alive until syscall returns
	runtime.KeepAlive(&vlanReq)
	runtime.KeepAlive(&ifreq)

	if errno != 0 {
		return VlanConfig{}, errno
	}

	return VlanConfig{
		Tag:    vlanReq.Tag,
		Parent: unix.ByteSliceToString(vlanReq.Parent[:]),
	}, nil
}
