package iprd

import (
	"net"
	"net/netip"
	"reflect"
	"testing"
)

func TestIsOperationalMulticastInterface(t *testing.T) {
	required := net.FlagUp | net.FlagRunning | net.FlagMulticast
	tests := []struct {
		name  string
		flags net.Flags
		want  bool
	}{
		{name: "all required flags", flags: required, want: true},
		{name: "additional flags", flags: required | net.FlagBroadcast, want: true},
		{name: "not administratively up", flags: net.FlagRunning | net.FlagMulticast},
		{name: "not running", flags: net.FlagUp | net.FlagMulticast},
		{name: "no multicast", flags: net.FlagUp | net.FlagRunning},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			iface := net.Interface{Flags: tt.flags}
			if got := isOperationalMulticast(iface); got != tt.want {
				t.Errorf("isOperationalMulticast() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestFilterOperationalMulticastInterfaces(t *testing.T) {
	required := net.FlagUp | net.FlagRunning | net.FlagMulticast
	ifaces := []net.Interface{
		{Index: 1, Name: "eth0", Flags: required},
		{Index: 2, Name: "virbr0", Flags: net.FlagUp | net.FlagMulticast},
		{Index: 3, Name: "down0", Flags: net.FlagRunning | net.FlagMulticast},
		{Index: 4, Name: "wlan0", Flags: required | net.FlagBroadcast},
	}

	got := filterOperationalMulticastInterfaces(ifaces)
	want := []net.Interface{ifaces[0], ifaces[3]}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("filterOperationalMulticastInterfaces() = %#v, want %#v", got, want)
	}
}

func TestFilterPrivateIPv4Interfaces(t *testing.T) {
	tests := []struct {
		name string
		ips  []string
		want bool
	}{
		{"10/8", []string{"10.0.0.1"}, true},
		{"172.16/12", []string{"172.31.0.1"}, true},
		{"mixed", []string{"203.0.113.2", "192.168.1.1", "10.0.1.1"}, true},
		{"public", []string{"172.32.0.1"}, false},
		{"IPv6 only", []string{"fd00::1", "2001:db8::1"}, false},
		{"other local ranges", []string{"127.0.0.1", "169.254.1.1", "100.64.0.1"}, false},
		{"no addresses", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ifaces := []net.Interface{{Index: 1}, {Index: 2}}
			got := filterPrivateIPv4Interfaces(ifaces, func(iface *net.Interface) ([]net.Addr, error) {
				if iface.Index == 1 {
					return nil, errors.New("addresses unavailable")
				}
				var addrs []net.Addr
				for _, ip := range tt.ips {
					addrs = append(addrs, &net.IPNet{IP: net.ParseIP(ip)})
				}
				return addrs, nil
			})
			if tt.want && (len(got) != 1 || got[0].Index != 2) || !tt.want && len(got) != 0 {
				t.Fatalf("unexpected selected interfaces: %v", got)
			}
		})
	}
}

func TestResolveMDNSInterfaces(t *testing.T) {
	required := net.FlagUp | net.FlagRunning | net.FlagMulticast
	ifaces := []net.Interface{
		{Index: 2, Name: "lan0", Flags: required},
		{Index: 7, Name: "vlan20", Flags: required},
		{Index: 9, Name: "down0", Flags: net.FlagUp | net.FlagMulticast},
	}

	got, err := resolveMDNSInterfaces(ifaces, []string{"lan0", "7", "2"})
	if err != nil {
		t.Fatalf("resolveMDNSInterfaces() error = %v", err)
	}
	want := []net.Interface{ifaces[0], ifaces[1]}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("resolveMDNSInterfaces() = %#v, want %#v", got, want)
	}
}

func TestResolveMDNSInterfacesRejectsInvalidSelectors(t *testing.T) {
	required := net.FlagUp | net.FlagRunning | net.FlagMulticast
	ifaces := []net.Interface{
		{Index: 2, Name: "lan0", Flags: required},
		{Index: 9, Name: "down0", Flags: net.FlagUp | net.FlagMulticast},
	}
	tests := []struct {
		name     string
		selector string
	}{
		{name: "empty", selector: ""},
		{name: "non-positive index", selector: "0"},
		{name: "missing name", selector: "vlan20"},
		{name: "missing index", selector: "7"},
		{name: "not operational", selector: "down0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := resolveMDNSInterfaces(ifaces, []string{tt.selector}); err == nil {
				t.Fatalf("resolveMDNSInterfaces(%q) returned nil error", tt.selector)
			}
		})
	}
}

func TestAppendUniqueMDNSInterfaceDeduplicatesBindOwner(t *testing.T) {
	required := net.FlagUp | net.FlagRunning | net.FlagMulticast
	lan := net.Interface{Index: 2, Name: "lan0", Flags: required}
	vlan := net.Interface{Index: 7, Name: "vlan20", Flags: required}

	got := appendUniqueMDNSInterface([]net.Interface{lan, vlan}, lan)
	want := []net.Interface{lan, vlan}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("appendUniqueMDNSInterface() = %#v, want %#v", got, want)
	}
}

func TestReloadOnMDNSInterfaceChange(t *testing.T) {
	previous := []mdnsInterfaceState{{
		Index:     2,
		Name:      "eth0",
		Flags:     net.FlagUp | net.FlagRunning | net.FlagMulticast,
		Addresses: []string{"192.168.1.107/24"},
	}}
	reloads := 0
	reload := func() { reloads++ }

	got := reloadOnMDNSInterfaceChange(previous, previous, reload)
	if reloads != 0 {
		t.Fatalf("unchanged state triggered %d reload(s), want 0", reloads)
	}
	if !reflect.DeepEqual(got, previous) {
		t.Fatalf("unchanged state returned %#v, want %#v", got, previous)
	}

	addressChanged := []mdnsInterfaceState{{
		Index:     2,
		Name:      "eth0",
		Flags:     net.FlagUp | net.FlagRunning | net.FlagMulticast,
		Addresses: []string{"192.168.1.108/24"},
	}}
	got = reloadOnMDNSInterfaceChange(got, addressChanged, reload)
	if reloads != 1 {
		t.Fatalf("address change triggered %d reload(s), want 1", reloads)
	}
	if !reflect.DeepEqual(got, addressChanged) {
		t.Fatalf("changed state returned %#v, want %#v", got, addressChanged)
	}

	got = reloadOnMDNSInterfaceChange(got, nil, reload)
	if reloads != 2 {
		t.Fatalf("interface removal triggered %d reload(s), want 2", reloads)
	}
	if got != nil {
		t.Fatalf("interface removal returned %#v, want nil", got)
	}
}

func TestNewMDNSService(t *testing.T) {
	service, err := newMDNSService("iprd-host.local", 7788, "0.4.6")
	if err != nil {
		t.Fatalf("newMDNSService() error = %v", err)
	}
	if got, want := service.Type.String(), "_iprd._tcp.local"; got != want {
		t.Errorf("service type = %q, want %q", got, want)
	}
	if got, want := service.Name, "IPR Daemon on iprd-host-local (7788)"; got != want {
		t.Errorf("service name = %q, want %q", got, want)
	}
	if got, want := service.Port, uint16(7788); got != want {
		t.Errorf("service port = %d, want %d", got, want)
	}
	if got, want := service.Hostname, "iprd-host-local.local"; got != want {
		t.Errorf("service hostname = %q, want %q", got, want)
	}
	wantText := []string{
		"txtvers=1",
		"protocol=iprd",
		"subscribe=iprd_subscribe",
		"status=iprd_status",
		"version=0.4.6",
	}
	if !reflect.DeepEqual(service.Text, wantText) {
		t.Errorf("service text = %#v, want %#v", service.Text, wantText)
	}
}

func TestNewMDNSServiceOmitsUnknownVersion(t *testing.T) {
	service, err := newMDNSService("iprd-host", 7788, "unknown")
	if err != nil {
		t.Fatalf("newMDNSService() error = %v", err)
	}
	want := []string{"txtvers=1", "protocol=iprd", "subscribe=iprd_subscribe", "status=iprd_status"}
	if !reflect.DeepEqual(service.Text, want) {
		t.Errorf("service text = %#v, want %#v", service.Text, want)
	}
}

func TestSanitizeMDNSInstanceHost(t *testing.T) {
	if got, want := sanitizeMDNSInstanceHost(" miner.example.local. "), "miner-example-local"; got != want {
		t.Errorf("sanitizeMDNSInstanceHost() = %q, want %q", got, want)
	}
	if got, want := sanitizeMDNSInstanceHost("矿机"), "unknown-host"; got != want {
		t.Errorf("sanitizeMDNSInstanceHost() = %q, want %q", got, want)
	}
	got := sanitizeMDNSInstanceHost("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
	if len(got) != 40 {
		t.Errorf("sanitized hostname length = %d, want 40", len(got))
	}
}

func TestNewMDNSServiceRejectsInvalidPort(t *testing.T) {
	for _, port := range []int{0, -1, 65536} {
		if _, err := newMDNSService("iprd-host", port, ""); err == nil {
			t.Errorf("newMDNSService(port=%d) returned nil error", port)
		}
	}
}

func TestParseMDNSBind(t *testing.T) {
	tests := []struct {
		name         string
		bind         string
		want         netip.Addr
		wantExplicit bool
		wantErr      bool
	}{
		{name: "empty wildcard"},
		{name: "IPv4 wildcard", bind: "0.0.0.0"},
		{name: "IPv6 wildcard", bind: "::"},
		{name: "private IPv4", bind: "192.168.1.20", want: netip.MustParseAddr("192.168.1.20"), wantExplicit: true},
		{name: "IPv4 mapped", bind: "::ffff:192.168.1.20", want: netip.MustParseAddr("192.168.1.20"), wantExplicit: true},
		{name: "loopback", bind: "127.0.0.1", wantErr: true},
		{name: "multicast", bind: "224.0.0.251", wantErr: true},
		{name: "invalid", bind: "not-an-ip", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, explicit, err := parseMDNSBind(tt.bind)
			if (err != nil) != tt.wantErr {
				t.Fatalf("parseMDNSBind(%q) error = %v, wantErr %v", tt.bind, err, tt.wantErr)
			}
			if err != nil {
				return
			}
			if got != tt.want || explicit != tt.wantExplicit {
				t.Errorf("parseMDNSBind(%q) = (%v, %v), want (%v, %v)", tt.bind, got, explicit, tt.want, tt.wantExplicit)
			}
		})
	}
}
