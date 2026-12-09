//go:build darwin

package iprd

import "golang.org/x/sys/unix"

type bsdVlanReq struct {
	Parent [unix.IFNAMSIZ]byte
	Tag    uint16
}

const bsdGetVlanRequest = unix.SIOCGETVLAN
