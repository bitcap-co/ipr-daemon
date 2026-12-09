package main

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/bitcap-co/ipr-daemon/pkg/iprd"
	iprdconfig "github.com/bitcap-co/ipr-daemon/pkg/iprd/config"
)

func TestRunSetupCreatesConfiguration(t *testing.T) {
	destination := filepath.Join(t.TempDir(), "iprd.toml")
	input := strings.Join([]string{
		"1",
		"1",
		"",
		"",
		"y",
		"",
		"y",
		"/tmp/iprd-capture.pcapng",
		"y",
		"",
		"y",
		"y",
		"y",
		"n",
		destination,
	}, "\n") + "\n"
	interfaces := []iprd.IPRInterface{{
		Index:        7,
		Name:         "eth0",
		FriendlyName: "eth0",
		IPv4:         net.ParseIP("192.168.1.20"),
		HardwareAddr: net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff},
	}}
	var output bytes.Buffer

	err := runSetup(strings.NewReader(input), &output, "", func() ([]iprd.IPRInterface, error) {
		return interfaces, nil
	})
	if err != nil {
		t.Fatalf("runSetup: %v\noutput:\n%s", err, output.String())
	}

	cfg, err := iprdconfig.NewIPRDConfigFromFile(destination)
	if err != nil {
		t.Fatalf("read generated config: %v", err)
	}
	if cfg.Auto {
		t.Fatal("generated config unexpectedly enabled auto mode")
	}
	if len(cfg.ListenInterfaces) != 1 || cfg.ListenInterfaces[0] != "eth0" {
		t.Fatalf("listen interfaces = %v, want [eth0]", cfg.ListenInterfaces)
	}
	if !cfg.MDNS || len(cfg.MDNSInterfaces) != 0 {
		t.Fatalf("mDNS config = enabled %v, interfaces %v; want enabled on all", cfg.MDNS, cfg.MDNSInterfaces)
	}
	if cfg.CaptureFile != "/tmp/iprd-capture.pcapng" || !cfg.RotateCaptureFiles {
		t.Fatalf("capture config = %q, rotation %v", cfg.CaptureFile, cfg.RotateCaptureFiles)
	}
	if !cfg.ForwardKnown || !cfg.FilterKnownPorts {
		t.Fatalf("known filtering = forward %v, ports %v; want both enabled", cfg.ForwardKnown, cfg.FilterKnownPorts)
	}
	if !cfg.PersistSuppressed {
		t.Fatalf("persist suppressed = %v; want enabled", cfg.PersistSuppressed)
	}
	if !strings.Contains(output.String(), "Configuration written to "+destination) {
		t.Fatalf("setup output did not confirm destination:\n%s", output.String())
	}
	interfacePosition := strings.Index(output.String(), "Available capture interfaces:")
	modePosition := strings.Index(output.String(), "Capture interface mode:")
	if interfacePosition < 0 || modePosition < 0 || interfacePosition > modePosition {
		t.Fatalf("available interfaces were not shown before capture mode:\n%s", output.String())
	}
}

func TestRunSetupCanonicalizesMDNSIndexToOSInterfaceName(t *testing.T) {
	destination := filepath.Join(t.TempDir(), "iprd.toml")
	input := strings.Join([]string{
		"1",
		"1",
		"",
		"",
		"y",
		"7,Ethernet 3,missing",
		"n",
		"y",
		"n",
		"n",
		"n",
		destination,
	}, "\n") + "\n"
	interfaces := []iprd.IPRInterface{{
		Index:        7,
		Name:         `\\Device\\NPF_{CAPTURE-ID}`,
		FriendlyName: "Ethernet 3",
		IPv4:         net.ParseIP("192.168.1.20"),
	}}
	var output bytes.Buffer

	err := runSetup(strings.NewReader(input), &output, "", func() ([]iprd.IPRInterface, error) {
		return interfaces, nil
	})
	if err != nil {
		t.Fatalf("runSetup: %v\noutput:\n%s", err, output.String())
	}

	cfg, err := iprdconfig.NewIPRDConfigFromFile(destination)
	if err != nil {
		t.Fatalf("read generated config: %v", err)
	}
	want := []string{"Ethernet 3", "missing"}
	if !reflect.DeepEqual(cfg.MDNSInterfaces, want) {
		t.Fatalf("mDNS interfaces = %v, want %v", cfg.MDNSInterfaces, want)
	}
	if got := cfg.ListenInterfaces; len(got) != 1 || got[0] != interfaces[0].Name {
		t.Fatalf("capture interfaces = %v, want pcap name %q", got, interfaces[0].Name)
	}
}

func TestRunSetupEditsExistingConfigurationWithExplicitFalseValues(t *testing.T) {
	destination := filepath.Join(t.TempDir(), "iprd.toml")
	cfg := iprdconfig.DefaultIPRDConfig()
	cfg.Auto = true
	cfg.AutoIncludeVLANs = true
	cfg.MDNS = true
	cfg.CaptureFile = "/tmp/old.pcapng"
	cfg.RotateCaptureFiles = true
	cfg.ForwardKnown = true
	cfg.FilterKnownPorts = true
	cfg.NoRootNetwork = true
	cfg.NetworkInclusions = []string{"192.168.1"}
	if err := iprdconfig.WriteIPRDConfigToFile(cfg, destination); err != nil {
		t.Fatalf("write existing config: %v", err)
	}

	input := strings.Join([]string{
		"",
		"n", // disable VLAN inclusion
		"",
		"",
		"n",
		"n",
		"y",
		"n",
		"n",
		"n",
		"",
	}, "\n") + "\n"
	var output bytes.Buffer
	err := runSetup(strings.NewReader(input), &output, destination, func() ([]iprd.IPRInterface, error) {
		return nil, fmt.Errorf("interface provider should not be called in auto mode")
	})
	if err != nil {
		t.Fatalf("runSetup: %v\noutput:\n%s", err, output.String())
	}

	updated, err := iprdconfig.NewIPRDConfigFromFile(destination)
	if err != nil {
		t.Fatalf("read updated config: %v", err)
	}
	if !updated.Auto {
		t.Fatal("updated config disabled auto mode")
	}
	if updated.AutoIncludeVLANs {
		t.Fatal("updated config did not disable VLAN inclusion")
	}
	if updated.MDNS || updated.CaptureFile != "" || updated.RotateCaptureFiles {
		t.Fatalf("optional services were not disabled: %#v", updated)
	}
	if updated.ForwardKnown || updated.FilterKnownPorts {
		t.Fatalf("known filtering was not disabled: forward %v, ports %v", updated.ForwardKnown, updated.FilterKnownPorts)
	}
	if updated.NoRootNetwork || len(updated.NetworkInclusions) > 0 {
		t.Fatalf("advanced BPF config was not cleared: no root %v, inclusions %v", updated.NoRootNetwork, updated.NetworkInclusions)
	}
}

func TestRunSetupChangesCaptureMode(t *testing.T) {
	for _, tc := range []struct {
		name          string
		startExplicit bool
		choice        string
		wantAuto      bool
		wantExplicit  bool
		wantVLANs     bool
	}{
		{"select explicit auto", false, "3\ny", true, true, true},
		{"keep explicit auto", true, "\n", true, true, true},
		{"switch to regular auto", true, "2\n", true, false, true},
		{"switch to manual", true, "1\n1", false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "iprd.toml")
			cfg := iprdconfig.DefaultIPRDConfig()
			cfg.Auto = tc.startExplicit
			cfg.AutoExplicit = tc.startExplicit
			cfg.AutoIncludeVLANs = tc.startExplicit
			if !cfg.Auto {
				cfg.ListenInterfaces = []string{"eth0"}
			}
			if err := iprdconfig.WriteIPRDConfigToFile(cfg, path); err != nil {
				t.Fatal(err)
			}
			input := strings.Join([]string{tc.choice, "", "", "n", "n", "y", "n", "n", "n", ""}, "\n") + "\n"
			var output bytes.Buffer
			err := runSetup(strings.NewReader(input), &output, path, func() ([]iprd.IPRInterface, error) {
				return []iprd.IPRInterface{{Index: 1, Name: "eth0", IPv4: net.ParseIP("192.168.1.20")}}, nil
			})
			if err != nil {
				t.Fatalf("runSetup: %v\n%s", err, output.String())
			}
			got, err := iprdconfig.NewIPRDConfigFromFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if got.Auto != tc.wantAuto || got.AutoExplicit != tc.wantExplicit {
				t.Errorf("auto/auto_explicit = %v/%v, want %v/%v", got.Auto, got.AutoExplicit, tc.wantAuto, tc.wantExplicit)
			}
			if got.AutoIncludeVLANs != tc.wantVLANs {
				t.Errorf("auto_include_vlans = %v, want %v", got.AutoIncludeVLANs, tc.wantVLANs)
			}
			if tc.wantAuto && (len(got.ListenInterfaces) != 0 || got.ListenInterface != "" || len(got.Interfaces) != 0) {
				t.Error("automatic mode retained manual selectors")
			}
		})
	}
}

func TestSetupPathsUsePlatformSystemDirectories(t *testing.T) {
	tests := map[string]struct {
		config  string
		log     string
		capture string
	}{
		"linux": {
			config:  "/etc/iprd/config.toml",
			log:     "/var/log/iprd/iprd.log",
			capture: "/var/log/iprd/capture.pcapng",
		},
		"freebsd": {
			config:  "/usr/local/etc/iprd/config.toml",
			log:     "/var/log/iprd/iprd.log",
			capture: "/var/log/iprd/capture.pcapng",
		},
		"darwin": {
			config:  "/Library/Application Support/iprd/config.toml",
			log:     "/Library/Logs/iprd/iprd.log",
			capture: "/Library/Logs/iprd/capture.pcapng",
		},
	}
	for goos, want := range tests {
		t.Run(goos, func(t *testing.T) {
			if got := setupConfigPath(goos, ""); got != want.config {
				t.Fatalf("setup config path = %q, want %q", got, want.config)
			}
			if got := setupLogPath(goos, ""); got != want.log {
				t.Fatalf("setup log path = %q, want %q", got, want.log)
			}
			if got := setupCapturePath(goos, ""); got != want.capture {
				t.Fatalf("setup capture path = %q, want %q", got, want.capture)
			}
		})
	}
}

func TestWriteDestinationCreatesMissingDefaultDirectory(t *testing.T) {
	defaultPath := filepath.Join(t.TempDir(), "iprd", "config.toml")
	var output bytes.Buffer
	prompter := &setupPrompter{
		reader: bufio.NewReader(strings.NewReader("\n\n")),
		out:    &output,
	}

	got, write, err := prompter.writeDestination(defaultPath)
	if err != nil {
		t.Fatalf("writeDestination: %v", err)
	}
	if !write || got != defaultPath {
		t.Fatalf("write destination = %q, %v; want %q, true", got, write, defaultPath)
	}
	if info, err := os.Stat(filepath.Dir(defaultPath)); err != nil || !info.IsDir() {
		t.Fatalf("default destination directory was not created: %v", err)
	}
}

func TestWriteDestinationRepromptsForMissingDirectory(t *testing.T) {
	root := t.TempDir()
	missing := filepath.Join(root, "missing", "iprd.toml")
	valid := filepath.Join(root, "iprd.toml")
	var output bytes.Buffer
	prompter := &setupPrompter{
		reader: bufio.NewReader(strings.NewReader(missing + "\nn\n" + valid + "\n")),
		out:    &output,
	}

	got, write, err := prompter.writeDestination(defaultSetupConfigPath())
	if err != nil {
		t.Fatalf("writeDestination: %v", err)
	}
	if !write || got != valid {
		t.Fatalf("write destination = %q, %v; want %q, true", got, write, valid)
	}
	if !strings.Contains(output.String(), "does not exist") {
		t.Fatalf("prompt did not explain missing directory:\n%s", output.String())
	}
}

func TestRunSetupCanCancelWithoutWriting(t *testing.T) {
	input := strings.Join([]string{
		"2",
		"", // keep VLAN inclusion disabled
		"",
		"",
		"n",
		"n",
		"y",
		"n",
		"n",
		"n",
		"n",
	}, "\n") + "\n"
	var output bytes.Buffer

	err := runSetup(strings.NewReader(input), &output, "", func() ([]iprd.IPRInterface, error) {
		return nil, fmt.Errorf("interface provider should not be called in auto mode")
	})
	if err != nil {
		t.Fatalf("runSetup: %v\noutput:\n%s", err, output.String())
	}
	if !strings.Contains(output.String(), "Configuration was not written.") {
		t.Fatalf("setup output did not report cancellation:\n%s", output.String())
	}
}

func TestExpandHomeDirectory(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("UserHomeDir: %v", err)
	}
	got := expandHomeDirectory(filepath.Join("~", "captures", "iprd.pcapng"))
	want := filepath.Join(home, "captures", "iprd.pcapng")
	if got != want {
		t.Fatalf("expanded path = %q, want %q", got, want)
	}
}

func TestPathCompleterCompletesFilesAndDirectories(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "alpha"), 0o755); err != nil {
		t.Fatalf("create completion directory: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "alpine.toml"), nil, 0o644); err != nil {
		t.Fatalf("create completion file: %v", err)
	}

	typed := filepath.Join(root, "al")
	got, offset := (pathCompleter{}).Do([]rune(typed), len([]rune(typed)))
	if offset != 2 {
		t.Fatalf("completion offset = %d, want 2", offset)
	}
	if len(got) != 2 || string(got[0]) != "pha"+string(os.PathSeparator) || string(got[1]) != "pine.toml" {
		t.Fatalf("completion candidates = %q, want alpha directory and alpine.toml", got)
	}
}

func TestExplicitForwardBind(t *testing.T) {
	tests := map[string]bool{
		"":               false,
		"0.0.0.0":        false,
		"::":             false,
		"192.168.1.20":   true,
		"2001:db8::1234": true,
	}
	for bind, want := range tests {
		if got := isExplicitForwardBind(bind); got != want {
			t.Errorf("isExplicitForwardBind(%q) = %v, want %v", bind, got, want)
		}
	}
}

func TestDefaultForwardBind(t *testing.T) {
	interfaces := []iprd.IPRInterface{
		{Index: 2, Name: "eth0", FriendlyName: "eth0", Description: "WAN", IPv4: net.ParseIP("10.0.0.20")},
		{Index: 7, Name: "eth1", FriendlyName: "eth1", Description: "LAN", IPv4: net.ParseIP("192.168.1.20")},
		{Index: 11, Name: "eth2", FriendlyName: "eth2", Description: "OPT1", IPv4: net.ParseIP("172.16.0.20")},
	}
	tests := []struct {
		name       string
		auto       bool
		selectors  []string
		interfaces []iprd.IPRInterface
		want       string
	}{
		{name: "auto uses LAN", auto: true, want: "192.168.1.20"},
		{name: "manual prefers selected LAN", selectors: []string{"eth0", "eth1"}, want: "192.168.1.20"},
		{name: "manual falls back to first selected", selectors: []string{"eth2", "eth0"}, want: "172.16.0.20"},
		{name: "auto without LAN uses all", auto: true, interfaces: interfaces[:1], want: "all"},
		{name: "manual without selection uses all", want: "all"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			available := tt.interfaces
			if available == nil {
				available = interfaces
			}
			if got := defaultForwardBind(tt.auto, tt.selectors, available); got != tt.want {
				t.Errorf("defaultForwardBind() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestSetupSummaryDescribesMDNSInterfaceSelection(t *testing.T) {
	tests := []struct {
		name string
		cfg  *iprdconfig.IPRDConfig
		want []string
	}{
		{
			name: "unspecified bind uses all interfaces",
			cfg: &iprdconfig.IPRDConfig{ForwardConfig: iprdconfig.ForwardConfig{
				Bind: "0.0.0.0",
				MDNS: true,
			}},
			want: []string{"mDNS interfaces:       All suitable interfaces"},
		},
		{
			name: "explicit bind includes owner and additional interfaces",
			cfg: &iprdconfig.IPRDConfig{ForwardConfig: iprdconfig.ForwardConfig{
				Bind:           "192.168.1.20",
				MDNS:           true,
				MDNSInterfaces: []string{"vlan20"},
			}},
			want: []string{"Interface owning 192.168.1.20", "mDNS additional:       vlan20"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var output bytes.Buffer
			(&setupPrompter{out: &output}).printSummary(tt.cfg)
			for _, want := range tt.want {
				if !strings.Contains(output.String(), want) {
					t.Fatalf("summary does not contain %q:\n%s", want, output.String())
				}
			}
		})
	}
}

func TestSelectedInterfaceConfigsPreservesIndexBasedOverrides(t *testing.T) {
	interfaces := []iprd.IPRInterface{{Index: 7, Name: "eth0", FriendlyName: "eth0"}}
	configs := []iprdconfig.InterfaceConfig{{
		Selector:          "7",
		NetworkInclusions: []string{"192.168.1"},
	}}

	got := selectedInterfaceConfigs(configs, []string{"eth0"}, interfaces)
	if len(got) != 1 {
		t.Fatalf("selected configs = %v, want one config", got)
	}
	if got[0].Selector != "eth0" || len(got[0].NetworkInclusions) != 1 {
		t.Fatalf("selected config = %#v, want canonical eth0 override", got[0])
	}
}

func TestParseInterfaceSelectionPrefersDisplayedInterfaceIndex(t *testing.T) {
	interfaces := []iprd.IPRInterface{
		{Index: 2, Name: "eth0", FriendlyName: "Ethernet"},
		{Index: 7, Name: "eth1", FriendlyName: "LAN"},
	}

	got, err := parseInterfaceSelection(interfaces, "2")
	if err != nil {
		t.Fatalf("parseInterfaceSelection: %v", err)
	}
	if len(got) != 1 || got[0] != "eth0" {
		t.Fatalf("selectors = %v, want displayed interface index 2 (eth0)", got)
	}
}

func TestParseInterfaceSelectionAcceptsMenuNumbersNamesAndIndexes(t *testing.T) {
	interfaces := []iprd.IPRInterface{
		{Index: 7, Name: "eth0", FriendlyName: "eth0"},
		{Index: 11, Name: "eth1", FriendlyName: "LAN"},
	}

	got, err := parseInterfaceSelection(interfaces, "1,LAN,11,eth0")
	if err != nil {
		t.Fatalf("parseInterfaceSelection: %v", err)
	}
	want := []string{"eth0", "eth1"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("selectors = %v, want %v", got, want)
	}
}
