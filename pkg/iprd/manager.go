package iprd

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	iprdconfig "github.com/bitcap-co/ipr-daemon/pkg/iprd/config"
	"github.com/gopacket/gopacket"
)

const (
	suppressionThreshold int = 10
)

// suppressionStore is used as a simple in-memory store for generic noise suppression on the network.
// It tracks the number of invalid packets per key and marks a key as suppressed if it reaches the threshold.
type suppressionStore struct {
	mu     sync.RWMutex
	counts map[string]int
}

func newSuppressionStore() *suppressionStore {
	return &suppressionStore{
		counts: make(map[string]int),
	}
}

func (s *suppressionStore) add(key string) {
	s.mu.Lock()
	s.counts[key]++
	s.mu.Unlock()
}

func (s *suppressionStore) shouldSuppress(key string) bool {
	s.mu.RLock()
	suppressed := s.counts[key] >= suppressionThreshold
	s.mu.RUnlock()
	return suppressed
}

func (s *suppressionStore) suppressedKeys() []string {
	s.mu.RLock()
	suppressed := make([]string, 0)
	for key, count := range s.counts {
		if count >= suppressionThreshold {
			suppressed = append(suppressed, key)
		}
	}
	s.mu.RUnlock()

	sort.Strings(suppressed)
	return suppressed
}

var (
	// ErrListenerManagerAlreadyStarted is returned when the listener manager is started more than once.
	ErrListenerManagerAlreadyStarted = errors.New("listener manager may only be run once")
)

// ListenerManager coordinates interface listeners, capture writing, packet
// processing, and a single combined IP report stream.
type ListenerManager struct {
	cfg         *iprdconfig.ListenerConfig
	log         Logger
	listeners   []*IPRListener
	processor   *PacketProcessor
	capture     *CaptureWriter
	reports     chan *IPReportPacket
	runOnce     sync.Once
	telemetry   managerTelemetry
	suppression *suppressionStore
}

// NewListenerManager returns a manager with one listener per configured
// interface. Auto mode pins listeners to the discovered interfaces instead.
func NewListenerManager(cfg *iprdconfig.ListenerConfig, logger Logger) (*ListenerManager, error) {
	if cfg == nil {
		cfg = iprdconfig.DefaultListenerConfig()
	}
	managerCfg, err := iprdconfig.NormalizeListenerConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("listener config: %w", err)
	}
	if logger == nil {
		logger = NewLogger()
	}
	capture := NewCaptureWriter(managerCfg.CaptureFile, managerCfg.RotateCaptureFiles, logger)
	managerCfg.CaptureFile = capture.Path()
	var suppression *suppressionStore
	if !managerCfg.DisableSuppression {
		suppression = newSuppressionStore()
	}
	cfg = managerCfg
	listeners, err := newManagedListeners(cfg, logger, GetInterfaces)
	if err != nil {
		return nil, fmt.Errorf("discover capture interfaces: %w", err)
	}
	return &ListenerManager{
		cfg:         cfg,
		log:         logger,
		listeners:   listeners,
		processor:   NewPacketProcessor(nil),
		capture:     capture,
		reports:     make(chan *IPReportPacket, 256),
		telemetry:   newManagerTelemetry(),
		suppression: suppression,
	}, nil
}

// SuppressedDevices returns the list of actively noise-suppressed source MAC addresses.
// A device is automatically suppressed by the manager when its invalid packet count reaches
// the suppression threshold.
func (m *ListenerManager) SuppressedDevices() []string {
	if m.suppression == nil {
		return nil
	}
	return m.suppression.suppressedKeys()
}

// Reports returns the manager's combined stream of validated IP reports.
// The stream is buffered; if the consumer falls behind and the buffer fills,
// packet processing applies backpressure until reports are consumed.
func (m *ListenerManager) Reports() <-chan *IPReportPacket {
	return m.reports
}

// Status returns a concurrency-safe snapshot of manager health and cumulative
// packet and listener diagnostics. Calling Status does not reset any counters.
func (m *ListenerManager) Status() ManagerStatus {
	status := m.telemetry.snapshot()
	status.SuppressedDeviceCount = len(m.SuppressedDevices())
	status.ListenersConfigured = len(m.listeners)
	status.Listeners = make([]ListenerStatus, 0, len(m.listeners))
	for _, listener := range m.listeners {
		listenerStatus := listener.status()
		status.Listeners = append(status.Listeners, listenerStatus)
		status.ActivationFailures += listenerStatus.ActivationFailures
		status.CaptureErrors += listenerStatus.CaptureErrors
		status.Reconnects += listenerStatus.Reconnects
		if listenerStatus.LastErrorAt.After(status.LastErrorAt) {
			status.LastError = listenerStatus.LastError
			status.LastErrorAt = listenerStatus.LastErrorAt
		}
		if listenerStatus.State == ListenerStateActive {
			status.ListenersActive++
		}
	}

	if status.State == ManagerStateStarting {
		switch {
		case status.ListenersConfigured > 0 && status.ListenersActive == status.ListenersConfigured:
			status.State = ManagerStateHealthy
		case status.ListenersActive > 0 || hasListenerFailure(status.Listeners):
			status.State = ManagerStateDegraded
		}
	}
	return status
}

func hasListenerFailure(listeners []ListenerStatus) bool {
	for _, listener := range listeners {
		if listener.State == ListenerStateReconnecting || listener.ActivationFailures > 0 || listener.CaptureErrors > 0 {
			return true
		}
	}
	return false
}

// Run processes captured packets while supervising every listener. Each
// listener reconnects independently; an unexpected listener termination stops
// the manager. Run returns when ctx is cancelled or a fatal error occurs.
// A manager may only be run once; Reports is closed before the first call returns.
func (m *ListenerManager) Run(ctx context.Context) error {
	started := false
	m.runOnce.Do(func() {
		started = true
	})
	if !started {
		return ErrListenerManagerAlreadyStarted
	}
	defer close(m.reports)
	m.telemetry.start()

	if len(m.listeners) == 0 {
		err := fmt.Errorf("no interfaces configured")
		m.telemetry.setState(ManagerStateFailed, err)
		return err
	}
	if err := m.capture.Open(); err != nil {
		m.telemetry.setState(ManagerStateFailed, err)
		return err
	}
	if m.cfg.Debug {
		m.log.Debug("--- DEBUG OUTPUT ON ---")
	}
	if m.cfg.ForwardKnown {
		m.log.Info("forwarding known ports only")
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	captures := make(chan CapturedPacket)
	results := make(chan error, len(m.listeners))
	var listenersDone sync.WaitGroup
	for _, listener := range m.listeners {
		listenersDone.Add(2)
		go func() {
			defer listenersDone.Done()
			results <- listener.Run(runCtx)
		}()
		go func() {
			defer listenersDone.Done()
			forwardCapturedPackets(runCtx, listener.Packets(), captures)
		}()
	}

	processingDone := make(chan struct{})
	go func() {
		defer close(processingDone)
		m.processPackets(runCtx, captures)
	}()
	m.log.Info(fmt.Sprintf("supervising %d interface listener(s)", len(m.listeners)))

	var runErr error
	select {
	case <-ctx.Done():
	case err := <-results:
		if ctx.Err() == nil {
			if err == nil {
				runErr = fmt.Errorf("interface listener stopped unexpectedly")
			} else {
				runErr = fmt.Errorf("interface listener stopped: %w", err)
			}
		}
	}
	cancel()
	listenersDone.Wait()
	<-processingDone
	finalErr := errors.Join(runErr, m.capture.Close())
	if finalErr != nil {
		m.telemetry.setState(ManagerStateFailed, finalErr)
	} else {
		m.telemetry.setState(ManagerStateStopped, nil)
	}
	return finalErr
}

func newManagedListeners(cfg *iprdconfig.ListenerConfig, logger Logger, discover func() ([]IPRInterface, error)) ([]*IPRListener, error) {
	if cfg.Auto {
		listenerCfg := *cfg
		listenerCfg.ListenInterfaces = nil
		listenerCfg.ListenInterface = ""
		listenerCfg.Interfaces = nil
		ifaces, err := discover()
		if err != nil {
			return nil, err
		}
		selected, err := selectLANInterfaces(ifaces, cfg.AutoExplicit)
		if err != nil {
			return nil, err
		}
		if cfg.AutoIncludeVLANs {
			parents := make(map[string]bool, len(selected))
			for _, iface := range selected {
				parents[iface.Name] = true
			}
			for i := range ifaces {
				iface := &ifaces[i]
				if iface.IsVlan() && parents[iface.Vlan.Parent] && !parents[iface.Name] {
					selected = append(selected, iface)
				}
			}
		}
		listeners := make([]*IPRListener, 0, len(selected))
		for _, iface := range selected {
			listeners = append(listeners, NewListener(&listenerCfg, logger, iface))
		}
		return listeners, nil
	}

	selectors := cfg.ListenInterfaces
	listeners := make([]*IPRListener, 0, len(selectors))
	for _, selector := range selectors {
		listenerCfg := *cfg
		listenerCfg.ListenInterfaces = []string{selector}
		listenerCfg.ListenInterface = selector
		bpfCfg := cfg.InterfaceConfigFor(selector)
		listenerCfg.NoRootNetwork = bpfCfg.NoRootNetwork
		listenerCfg.FilterKnownPorts = bpfCfg.FilterKnownPorts
		listenerCfg.IgnoredDevices = bpfCfg.IgnoredDevices
		listenerCfg.NetworkInclusions = bpfCfg.NetworkInclusions
		listenerCfg.NetworkExclusions = bpfCfg.NetworkExclusions
		listeners = append(listeners, NewListener(&listenerCfg, logger, nil))
	}
	return listeners, nil
}

func forwardCapturedPackets(ctx context.Context, packets <-chan CapturedPacket, captures chan<- CapturedPacket) {
	for {
		select {
		case captured := <-packets:
			select {
			case captures <- captured:
			case <-ctx.Done():
				return
			}
		case <-ctx.Done():
			return
		}
	}
}

func (m *ListenerManager) processPackets(ctx context.Context, captures <-chan CapturedPacket) {
	for {
		select {
		case captured := <-captures:
			if err := m.capture.Write(captured); err != nil {
				m.telemetry.captureWriteErrors.Add(1)
				m.log.Error(fmt.Errorf("failed to write packet to capture file: %w", err))
			}
			if report := m.processCapturedPacket(captured); report != nil {
				select {
				case m.reports <- report:
				case <-ctx.Done():
					return
				}
			}
		case <-ctx.Done():
			return
		}
	}
}

func (m *ListenerManager) processCapturedPacket(captured CapturedPacket) *IPReportPacket {
	m.telemetry.processed.Add(1)
	packetAt := captured.CaptureInfo.Timestamp
	if packetAt.IsZero() {
		packetAt = time.Now()
	}
	m.telemetry.recordPacket(packetAt)

	ipr, err := captured.ToIPRPacket()
	if err != nil {
		m.telemetry.invalid.Add(1)
		return nil
	}
	ipr.InterfaceName = captured.Interface.Name
	if ipr.InterfaceName == "" {
		ipr.InterfaceName = captured.Interface.FriendlyName
	}
	if ipr.InterfaceName == "" {
		ipr.InterfaceName = fmt.Sprintf("#%d", captured.Interface.Index)
	}

	if m.suppression != nil && m.suppression.shouldSuppress(ipr.SrcMAC) {
		m.telemetry.suppressed.Add(1)
		m.log.Warn(fmt.Sprintf("%s - suppressed device: %s", ipr.String(), ipr.SrcMAC))
		return nil
	}

	if err := m.processor.ParseIPReportPacket(ipr); err != nil {
		if errors.Is(err, ErrDuplicatePacket) {
			m.telemetry.duplicates.Add(1)
			m.log.Warn(fmt.Sprintf("%s - %s", ipr.String(), err))
		} else if IsInvalidIPReportError(err) {
			m.telemetry.invalid.Add(1)
			m.log.Warn(fmt.Sprintf("%s - %s", ipr.String(), err))
		} else {
			m.telemetry.invalid.Add(1)
			// increment source MAC invalid count towards noise suppression.
			if m.suppression != nil {
				m.suppression.add(ipr.SrcMAC)
			}
		}
		if m.cfg.Debug {
			m.log.Error(fmt.Errorf("%s - not valid: %w", ipr.String(), err))
			m.log.Debug("--- PACKET DUMP ---")
			packet := gopacket.NewPacket(captured.Data, captured.LinkType, gopacket.Default)
			packet.Metadata().CaptureInfo = captured.CaptureInfo
			m.log.Debug(fmt.Sprintf("%s\n", packet.Dump()))
		}
		return nil
	}
	if m.cfg.ForwardKnown && ipr.MinerHint == UnknownType {
		m.telemetry.unknownFiltered.Add(1)
		m.log.Warn(fmt.Sprintf("received unknown IP Report %s", ipr.String()))
		return nil
	}

	m.telemetry.recordReport(packetAt)
	m.log.Info(fmt.Sprintf("received IP Report %s", ipr.String()))
	if m.cfg.Debug {
		m.log.Debug(fmt.Sprintf("UDP Payload (%d) -> %s", ipr.CaptureLength, ipr.Payload))
	}
	return ipr
}
