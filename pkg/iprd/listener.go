package iprd

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	iprdconfig "github.com/bitcap-co/ipr-daemon/pkg/iprd/config"
	"github.com/gopacket/gopacket/pcap"
)

const (
	// captureTimeout bounds a single blocking read so the capture loop can
	// periodically check for shutdown/cancellation rather than block forever.
	captureTimeout = time.Second
	// reconnect backoff bounds for the supervised Run loop.
	reconnectMinBackoff = time.Second
	reconnectMaxBackoff = 30 * time.Second
)

const (
	bpfTemplate string = "(%s and (dst net 255 or %s) and udp src portrange 1024-65535 and %s"
)

type IPRListener struct {
	cfg          *iprdconfig.ListenerConfig
	log          Logger
	iface        *IPRInterface
	ifacePinned  bool
	resolvedName string
	inactive     *pcap.InactiveHandle
	handle       *pcap.Handle
	packets      chan CapturedPacket
	telemetry    listenerTelemetry
}

// NewListener returns a new IPRListener configured by ListenerConfig. If logger is nil, a new IPRLogger is created.
// If iface is supplied it is pinned and reused; otherwise the interface is resolved from cfg (and re-resolved on each reconnect).
func NewListener(cfg *iprdconfig.ListenerConfig, logger Logger, iface *IPRInterface) *IPRListener {
	if cfg == nil {
		cfg = iprdconfig.DefaultListenerConfig()
	}
	if logger == nil {
		logger = NewLogger()
	}

	interfaceName := cfg.ListenInterface
	if iface != nil {
		interfaceName = iface.Name
		if interfaceName == "" {
			interfaceName = iface.FriendlyName
		}
	}
	return &IPRListener{
		cfg:         cfg,
		log:         logger,
		iface:       iface,
		ifacePinned: iface != nil,
		packets:     make(chan CapturedPacket),
		telemetry:   newListenerTelemetry(interfaceName),
	}
}

// Packets returns the listener's stream of raw captured packets.
func (l *IPRListener) Packets() <-chan CapturedPacket {
	return l.packets
}

func (l *IPRListener) status() ListenerStatus {
	return l.telemetry.snapshot()
}

// setupBPF builds a new BPF filter expression based on the listener's configuration.
// rootNetwork is the interface's IPv4 network address for inclusion in the filter.
func (l *IPRListener) setupBPF(rootNetwork string) error {
	var srcNetworks, dstNetworks, dstPorts strings.Builder
	srcNetworks.WriteString("src host ")

	// gather networks from configuration
	var networks = []string{}
	if !l.cfg.NoRootNetwork {
		networks = append(networks, rootNetwork)
	}
	for _, include := range l.cfg.NetworkInclusions {
		if p := ParseBPFNetwork(include); p != "" {
			networks = append(networks, p)
		}
	}
	// build networks as source/destination filters
	for i, p := range networks {
		sep := " or "
		if i == len(networks)-1 {
			sep = ""
		}
		fmt.Fprintf(&srcNetworks, "%s%s", p, sep)
		fmt.Fprintf(&dstNetworks, "%s%s", p, sep)
	}

	// append source network exclusions
	for _, exclude := range l.cfg.NetworkExclusions {
		if p := ParseBPFNetwork(exclude); p != "" {
			fmt.Fprintf(&srcNetworks, " and not %s", p)
		}
	}
	fmt.Fprintf(&srcNetworks, ")")

	// gather MAC addresses to exclude
	var ignored = []string{}
	for _, mac := range l.cfg.IgnoredDevices {
		if m := ParseMACAddress(mac); m != "" {
			ignored = append(ignored, m)
		}
	}

	// build ignored devices as BPF filter string
	if len(ignored) > 0 {
		var ignoredAddrs strings.Builder
		ignoredAddrs.WriteString(" and not (ether host ")
		for i, mac := range ignored {
			sep := " or "
			if i == len(ignored)-1 {
				sep = ""
			}
			fmt.Fprintf(&ignoredAddrs, "%s%s", mac, sep)
		}
		ignoredAddrs.WriteString(")")
		srcNetworks.WriteString(ignoredAddrs.String())
	}

	// build UDP dst ports as BPF filter string
	if l.cfg.FilterKnownPorts {
		knownPorts := GetKnownMinerPorts()
		dstPorts.WriteString("(udp port ")
		for i, port := range knownPorts {
			sep := " or "
			if i == len(knownPorts)-1 {
				sep = ""
			}
			fmt.Fprintf(&dstPorts, "%d%s", port, sep)
		}
		dstPorts.WriteString(")")
	} else {
		dstPorts.WriteString("udp dst portrange 1024-65535")
	}

	bpfExpr := fmt.Sprintf(bpfTemplate, srcNetworks.String(), dstNetworks.String(), dstPorts.String())
	if err := l.handle.SetBPFFilter(bpfExpr); err != nil {
		return fmt.Errorf("failed to set BPF expression: %w", err)
	}
	l.log.Info(fmt.Sprintf("set BPF filter expression: %s", bpfExpr))
	return nil
}

// setupHandle resolves the interface (if not already set), opens and activates a new
// pcap handle, and installs the BPF filter. It leaves l.handle ready for capture.
func (l *IPRListener) setupHandle() error {
	var err error
	if l.iface == nil {
		if err = l.setInterface(); err != nil {
			return err
		}
	}
	l.inactive, err = pcap.NewInactiveHandle(l.iface.Name)
	if err != nil {
		return fmt.Errorf("failed to create handle: %w", err)
	}
	defer l.inactive.CleanUp()

	// configure new handle.
	if err = l.inactive.SetSnapLen(int(captureSnapLen)); err != nil {
		return fmt.Errorf("could not set snap len: %w", err)
	} else if err = l.inactive.SetPromisc(true); err != nil {
		return fmt.Errorf("could not set promisc mode: %w", err)
	} else if err = l.inactive.SetTimeout(captureTimeout); err != nil {
		return fmt.Errorf("could not set timeout: %w", err)
	}
	if l.handle, err = l.inactive.Activate(); err != nil {
		return fmt.Errorf("failed to activate handle: %w", err)
	}
	l.log.Info(fmt.Sprintf("activate handle on interface: %s (%s)", l.iface.FriendlyName, l.iface.MACAddr()))
	interfaceName := l.iface.Name
	if interfaceName == "" {
		interfaceName = l.iface.FriendlyName
	}
	l.telemetry.setInterface(interfaceName)
	l.log.Info(fmt.Sprintf("interface network %s: %s", l.iface.FriendlyName, l.iface.Network()))
	if err = l.setupBPF(l.iface.Network()); err != nil {
		return err
	}
	return nil
}

func (l *IPRListener) closeHandle() {
	if l.handle != nil {
		l.handle.Close()
		l.handle = nil
	}
}

// Activate creates a new active handle on iface. Exclusive for use with Listen() and must be called once before.
func (l *IPRListener) Activate() error {
	l.telemetry.setState(ListenerStateStarting, nil)
	if err := l.setupHandle(); err != nil {
		l.telemetry.activationFailures.Add(1)
		l.telemetry.setState(ListenerStateStopped, err)
		return err
	}
	l.telemetry.setState(ListenerStateActive, nil)
	return nil
}

// Listen starts reading packets from the active handle and sends raw capture
// events to Packets() channel. It blocks until the handle errors which then closes the handle and stops.
// Deprecated: Use Run() instead for persistent reconnects on handle errors/interface changes.
func (l *IPRListener) Listen() {
	defer l.closeHandle()
	defer l.telemetry.setState(ListenerStateStopped, nil)
	l.telemetry.setState(ListenerStateActive, nil)
	l.log.Info("start listen...")
	if err := l.capture(context.Background()); err != nil {
		l.telemetry.captureErrors.Add(1)
		l.telemetry.setState(ListenerStateStopped, err)
		l.log.Error(fmt.Errorf("capture stopped: %w", err))
	}
}

// Run supervises capture on the interface: it activates a handle, captures until the
// handle errors (e.g. the interface goes down/away) or ctx is cancelled, and on error
// re-resolves the interface and re-activates with exponential backoff. It returns when
// ctx is cancelled. The packet channel and any downstream consumers stay intact
// across reconnects. Run is the resilient alternative to Activate()+Listen().
func (l *IPRListener) Run(ctx context.Context) error {
	defer l.closeHandle()
	defer l.telemetry.setState(ListenerStateStopped, nil)

	backoff := reconnectMinBackoff
	firstActivation := true
	for {
		if firstActivation {
			l.telemetry.setState(ListenerStateStarting, nil)
		} else {
			l.telemetry.setState(ListenerStateReconnecting, nil)
		}
		if err := l.activateForRun(); err != nil {
			l.telemetry.activationFailures.Add(1)
			l.telemetry.setState(ListenerStateReconnecting, err)
			l.log.Warn(fmt.Sprintf("failed to activate capture: %v; retrying in %s", err, backoff))
			if !sleepCtx(ctx, backoff) {
				return nil
			}
			backoff = nextBackoff(backoff)
			firstActivation = false
			continue
		}
		l.telemetry.setState(ListenerStateActive, nil)
		backoff = reconnectMinBackoff

		capErr := l.capture(ctx)
		l.closeHandle()
		if ctx.Err() != nil {
			return nil
		}
		if capErr != nil {
			l.telemetry.captureErrors.Add(1)
			l.telemetry.setState(ListenerStateReconnecting, capErr)
			l.log.Warn(fmt.Sprintf("capture stopped: %v; reconnecting in %s", capErr, backoff))
		} else {
			l.telemetry.setState(ListenerStateReconnecting, nil)
			l.log.Warn(fmt.Sprintf("capture ended; reconnecting in %s", backoff))
		}
		l.telemetry.reconnects.Add(1)
		if !sleepCtx(ctx, backoff) {
			return nil
		}
		firstActivation = false
		backoff = nextBackoff(backoff)
	}
}

// activateForRun re-resolves the interface (unless pinned at construction) so a changed
// index or LAN re-detection is picked up, then opens a fresh handle.
func (l *IPRListener) activateForRun() error {
	if !l.ifacePinned {
		l.iface = nil
	}
	return l.setupHandle()
}

// capture reads packets from the active handle until ctx is cancelled (returns nil) or
// a read error occurs (returns the error, so the caller can decide to reconnect).
func (l *IPRListener) capture(ctx context.Context) error {
	linkType := l.handle.LinkType()
	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}

		data, ci, err := l.handle.ReadPacketData()
		if err != nil {
			// timeout just means no packet arrived within captureTimeout; loop.
			if errors.Is(err, pcap.NextErrorTimeoutExpired) {
				continue
			}
			return err
		}

		eventCI := ci
		eventCI.InterfaceIndex = l.iface.Index
		captured := CapturedPacket{
			Data:        data,
			CaptureInfo: eventCI,
			LinkType:    linkType,
			Interface:   *l.iface,
		}
		select {
		case l.packets <- captured:
		case <-ctx.Done():
			return nil
		}
	}
}

// sleepCtx waits for d or until ctx is cancelled. Returns false if ctx was cancelled.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// nextBackoff doubles cur, capped at reconnectMaxBackoff.
func nextBackoff(cur time.Duration) time.Duration {
	next := cur * 2
	if next > reconnectMaxBackoff {
		return reconnectMaxBackoff
	}
	return next
}

// setInterface finds the specified interface from config and sets on listener.
// returns error if fails to find.
//
// Once an interface has been resolved via an explicit -i selection, subsequent calls
// re-resolve by the cached interface name rather than the original selector: interface
// indexes are ephemeral (a removed/recreated interface gets a new index), so re-resolving
// by index would never recover on reconnect. Auto mode always re-detects via the LAN
// description match.
func (l *IPRListener) setInterface() error {
	var iface *IPRInterface
	var err error
	switch {
	case l.cfg.Auto:
		iface, err = GetLANInterface()
	case l.resolvedName != "":
		iface, err = GetInterfaceByName(l.resolvedName)
	default:
		// find interface by name or index from config
		if index, aerr := strconv.Atoi(l.cfg.ListenInterface); aerr == nil {
			iface, err = GetInterfaceByIndex(index)
		} else {
			iface, err = GetInterfaceByName(l.cfg.ListenInterface)
		}
	}
	if err != nil {
		return err
	}
	// sanity check to make sure that interface has UP flag
	if !iface.IsUp() {
		return fmt.Errorf("interface %s is not marked at UP", iface.FriendlyName)
	}
	l.iface = iface
	if !l.cfg.Auto {
		l.resolvedName = iface.Name
	}
	return nil
}
