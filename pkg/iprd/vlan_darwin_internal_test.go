//go:build darwin

package iprd

import (
	"testing"
	"unsafe"
)

func TestDarwinVlanReqABILayout(t *testing.T) {
	var req bsdVlanReq

	if got := unsafe.Sizeof(req); got != 18 {
		t.Errorf("bsdVlanReq size = %d, want 18", got)
	}
	if got := unsafe.Offsetof(req.Tag); got != 16 {
		t.Errorf("bsdVlanReq.Tag offset = %d, want 16", got)
	}
}

func TestDarwinIfReqABILayout(t *testing.T) {
	var req bsdIfReq

	if got := unsafe.Sizeof(req); got != 32 {
		t.Errorf("bsdIfReq size = %d, want 32", got)
	}
	if got := unsafe.Offsetof(req.Data); got != 16 {
		t.Errorf("bsdIfReq.Data offset = %d, want 16", got)
	}
}
