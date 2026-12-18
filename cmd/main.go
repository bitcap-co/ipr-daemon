// standalone IP Report Daemon CLI
package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/bitcap-co/ipr-daemon/pkg/iprd"
	iprdconfig "github.com/bitcap-co/ipr-daemon/pkg/iprd/config"
)

var (
	// build variables set at build time via ldflags
	VERSION   = "unknown"
	BUILDINFO = "unknown"
	TAG       = "NO-TAG"
	COMMIT    = "unknown"
	DELTA     = ""

	log = iprd.NewLogger()

	// flags
	flVersion            = flag.Bool("version", false, "Prints ipr-daemon version information and exits.")
	flSetup              = flag.Bool("setup", false, "Runs an interactive configuration wizard and exits. Use -c to edit an existing configuration.")
	flList               = flag.Bool("list", false, "Lists all available network interfaces for IP report listening and exits.")
	flStatus             = flag.Bool("status", false, "Queries health/status of a running daemon and exits.\nDefaults to local daemon, use -b, -p, -c flags to specify a remote endpoint.")
	flStatusJSON         = flag.Bool("status-json", false, "Queries health/status of a running daemon and prints as JSON.")
	flDebug              = flag.Bool("d", false, "Switch to enable packet debugging output.")
	flAuto               = flag.Bool("a", false, "Switch to automatically resolve all non-VLAN and explicit LAN interfaces at runtime for listening. Overrides -i flag.")
	flAutoExplicit       = flag.Bool("explicit", false, "Switch to resolve the first explicitly marked LAN interface by it's description (aimed for OPNsense/pfSense).\nExclusively used with -a/auto mode.")
	flIncludeVLANs       = flag.Bool("include-vlans", false, "Switch to also listen on configured VLANs of automatically resolved LAN interfaces.\nExclusively used with -a/auto mode.")
	flInterfaces         = make(iprdconfig.FlagInterface)
	flForwardKnown       = flag.Bool("known", false, "Switch to only forward IP reports from known miner types over TCP broadcast stream.\nUnknown IP reports are logged but not forwarded.")
	flNoRootNetwork      = flag.Bool("no-root-network", false, "Switch to remove interface network from BPF filter. Must add additional network inclusion(s) via -add-network flag.\n(Global: applies to all interface selectors.)")
	flFilterKnownPorts   = flag.Bool("known-ports", false, "Switch to only allow packets from ports of known miner types through the BPF filter.\nThis has a similar effect to -known but unknown packets are dropped entirely and not logged/captured.\n(Global: applies to all interface selectors.)")
	flNetworkInclusions  iprdconfig.FlagSlice
	flNetworkExclusions  iprdconfig.FlagSlice
	flIgnoredDevices     iprdconfig.FlagSlice
	flCaptureFile        = flag.String("capture-file", "", "Path to write captured packets to in PCAP-NG format for replay/debugging.")
	flRotateCaptureFiles = flag.Bool("rotate-capture", false, "Switch to rotate up to four capture files instead of flushing the active file at its size limit.")
	flDisableSuppression = flag.Bool("disable-suppression", false, "Switch to disable automatic suppression of unrecognized/unknown network traffic.\nAutomatic suppression is enabled by default to suppress network devices sending unrecognized/invalid traffic\nfor \"less-isolated\" networks/interfaces (e.g. other network devices on the same network).")
	flPersistSuppressed  = flag.Bool("persist-suppressed", false, "Switch to persist currently suppressed devices as globally ignored devices in the pointed configuration file. Effective on next daemon restart.")
	flForwardBind        = flag.String("b", "", "Bind address for the TCP broadcast stream; target host in status mode. Empty binds all interfaces.")
	flForwardPort        = flag.Int("p", 7788, "Forwarding port for the TCP broadcast stream.")
	flMDNS               = flag.Bool("mdns", false, "Switch to enable mDNS/DNS-SD advertising of the TCP forwarding endpoint.")
	flMDNSInterfaces     iprdconfig.FlagSlice
	flConfigFile         = flag.String("c", "", "Path to TOML configuration file. Overrides any other supplied flags.")
	flWriteConfig        = flag.String("w", "", "Path to TOML configuration file. Writes the supplied arguments to new config file or updates an existing one.")
)

func main() {
	flag.Var(&flInterfaces, "i", "Interface selectors (name/index), optionally followed by BPF options (for example: eth0:no-root-network,add-network=192.168.1).\nThis flag supports chaining, comma-separated selectors, and index ranges (for example: 8-21,23).")
	flag.Var(&flIgnoredDevices, "ignore", "List of MAC addresses to exclude in BPF filter.\nThis flag supports chaining or comma-separated string.\n(Global: applies to all interface selectors.)")
	flag.Var(&flNetworkInclusions, "add-network", "List of networks to append to BPF filter. Networks are IPv4 network numbers that can be written as a dotted quad, triple, pair or a single number.\nThis flag supports chaining or comma-separated string.\n(Global: applies to all interface selectors.)")
	flag.Var(&flNetworkExclusions, "exclude", "List of networks to additionally exclude from BPF filter.\nThis flag supports chaining or comma-separated string.\n(Global: applies to all interface selectors.)")
	flag.Var(&flMDNSInterfaces, "advertise", "Interface names or indexes on which to advertise mDNS.\nThis flag supports chaining or comma-separated values. The interface owning forward_bind is always included.")
	flag.Parse()

	// interactive configuration mode.
	if *flSetup {
		var incompatible []string
		flag.Visit(func(supplied *flag.Flag) {
			if supplied.Name != "setup" && supplied.Name != "c" {
				incompatible = append(incompatible, "-"+supplied.Name)
			}
		})
		if len(incompatible) > 0 {
			log.Fatal(fmt.Errorf("-setup cannot be combined with %s", strings.Join(incompatible, ", ")))
		}
		if len(flag.Args()) > 0 {
			log.Fatal(fmt.Errorf("-setup does not accept positional arguments"))
		}
		if err := runSetup(os.Stdin, os.Stdout, *flConfigFile, iprd.GetInterfaces); err != nil {
			log.Fatal(err)
		}
		return
	}

	// print version information and exit.
	if *flVersion {
		delta := ""
		if len(DELTA) > 0 {
			delta = fmt.Sprintf(" [%s delta]", DELTA)
			TAG = "Unknown"
		}
		fmt.Printf("ipr-daemon v%s\n", VERSION)
		fmt.Printf("%s (%s)%s built at %s\n", COMMIT, TAG, delta, BUILDINFO)
		return
	}

	// list interfaces and exit.
	if *flList {
		ifaces, err := iprd.GetInterfaces()
		if err != nil {
			log.Fatal(err)
		}
		for _, iface := range ifaces {
			fmt.Println(iface.String())
		}
		return
	}

	// build/set configuration.
	listenInterfaces := flInterfaces.Selectors()
	listenInterface := ""
	if len(listenInterfaces) > 0 {
		listenInterface = listenInterfaces[0]
	}
	rawCfg := iprdconfig.IPRDConfig{
		ListenerConfig: iprdconfig.ListenerConfig{
			Debug:            *flDebug,
			Auto:             *flAuto,
			AutoExplicit:     *flAutoExplicit,
			AutoIncludeVLANs: *flIncludeVLANs,
			ListenInterfaces: listenInterfaces,
			// Keep the first selector available through the legacy singular field.
			ListenInterface:    listenInterface,
			Interfaces:         flInterfaces.Configs(),
			ForwardKnown:       *flForwardKnown,
			NoRootNetwork:      *flNoRootNetwork,
			FilterKnownPorts:   *flFilterKnownPorts,
			IgnoredDevices:     []string(flIgnoredDevices),
			NetworkInclusions:  []string(flNetworkInclusions),
			NetworkExclusions:  []string(flNetworkExclusions),
			CaptureFile:        *flCaptureFile,
			RotateCaptureFiles: *flRotateCaptureFiles,
			DisableSuppression: *flDisableSuppression,
			PersistSuppressed:  *flPersistSuppressed,
		},
		ForwardConfig: iprdconfig.ForwardConfig{
			Bind:           *flForwardBind,
			Port:           *flForwardPort,
			MDNS:           *flMDNS,
			MDNSInterfaces: []string(flMDNSInterfaces),
		},
	}
	// config mode
	if *flWriteConfig != "" {
		// normalize the output file path to .toml extension
		*flWriteConfig = strings.Split(*flWriteConfig, ".")[0]
		*flWriteConfig = *flWriteConfig + ".toml"
		finalCfg := &rawCfg
		if curr, err := iprdconfig.NewIPRDConfigFromFile(*flWriteConfig); err == nil {
			// config file exists, merge with current config.
			finalCfg, err = updateExistingConfig(curr, &rawCfg)
			if err != nil {
				log.Fatal(err)
			}
		}
		normalizeDaemonConfig(finalCfg, iprd.GetInterfaces, net.Interfaces)
		if err := iprdconfig.WriteIPRDConfigToFile(finalCfg, *flWriteConfig); err != nil {
			log.Fatal(err)
		}
		log.Info(fmt.Sprintf("successfully wrote -> %s", *flWriteConfig))
		return
	}
	var cfg *iprdconfig.IPRDConfig
	var err error
	if *flConfigFile != "" {
		cfg, err = iprdconfig.NewIPRDConfigFromFile(*flConfigFile)
		if err != nil {
			log.Fatal(err)
		}
	} else {
		cfg, err = iprdconfig.ParseConfig(&rawCfg)
		if err != nil {
			log.Fatal(err)
		}
	}
	// status mode
	if *flStatus || *flStatusJSON {
		response, err := requestStatus(cfg.Bind, cfg.Port)
		if err != nil {
			log.Fatal(err)
		}
		if err := writeStatus(os.Stdout, response, *flStatusJSON); err != nil {
			log.Fatal(err)
		}
		return
	}

	// enter run mode
	normalizeDaemonConfig(cfg, iprd.GetInterfaces, net.Interfaces)
	if err := cfg.Validate(); err != nil {
		log.Fatal(err)
	}
	// no interface providers; exit. Auto mode discovers its interface at runtime.
	if !cfg.Auto && len(cfg.ListenInterfaces) == 0 {
		flag.Usage()
		log.Fatal(fmt.Errorf("no listen interface(s) specified"))
	}

	log.Info("start IP Report Daemon...")
	// cancel on SIGINT/SIGTERM for a clean shutdown of the reconnect loop.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// initialize the capture and packet-processing manager.
	manager, err := iprd.NewListenerManager(&cfg.ListenerConfig, log)
	if err != nil {
		log.Fatal(err)
	}

	// initialize TCP broadcast stream.
	broadcaster, err := iprd.NewBroadcaster(log, cfg.Bind, cfg.Port)
	if err != nil {
		log.Fatal(err)
	}
	broadcaster.SetDaemonInfo(iprd.DaemonInfo{
		Version:    VERSION,
		Tag:        TAG,
		CommitHash: COMMIT,
		Delta:      DELTA,
		BuildTime:  BUILDINFO,
	})
	broadcaster.SetStatusProvider(manager)
	// start listening for incoming connections.
	go broadcaster.Listen()

	// start opted-in mDNS service advertisement (_iprd._tcp.local.)
	var mdnsAdvertiser *iprd.MDNSAdvertiser
	if cfg.MDNS {
		mdnsAdvertiser, err = iprd.NewMDNSAdvertiser(log, cfg.Bind, cfg.Port, VERSION, cfg.MDNSInterfaces)
		if err != nil {
			log.Warn(fmt.Sprintf("failed to advertise mDNS service: %v", err))
		} else {
			defer func() {
				if err := mdnsAdvertiser.Close(); err != nil {
					log.Warn(fmt.Sprintf("failed to withdraw mDNS service: %v", err))
				}
			}()
			log.Info(fmt.Sprintf("advertising mDNS service -> %s.local. port %d", iprd.MDNSServiceType, cfg.Port))
			log.Info(fmt.Sprintf("selected advertising interfaces: %v", mdnsAdvertiser.AdvertisedInterfaces()))
		}
	}

	// start message handler func.
	go func() {
		for {
			select {
			case report, ok := <-manager.Reports():
				if !ok {
					return
				}
				// Create the transport message once so its packet ID remains stable.
				broadcast, err := iprd.NewIPRBroadcastMessage(report)
				if err != nil {
					log.Error(err)
					continue
				}
				msg, err := broadcast.Marshal()
				if err != nil {
					log.Error(err)
					continue
				}
				select {
				case broadcaster.Msgs <- msg:
				case <-ctx.Done():
					return
				}
			case err := <-broadcaster.Errs:
				log.Error(err)
			case <-ctx.Done():
				return
			}
		}
	}()
	log.Info(fmt.Sprintf("set tcp forwarding -> %s", net.JoinHostPort(cfg.Bind, strconv.Itoa(cfg.Port))))
	log.Info("successfully initialized iprd!")

	// Supervise capture and packet processing until the context is cancelled.
	if err := manager.Run(ctx); err != nil {
		if mdnsAdvertiser != nil {
			if closeErr := mdnsAdvertiser.Close(); closeErr != nil {
				log.Warn(fmt.Sprintf("failed to withdraw mDNS service: %v", closeErr))
			}
		}
		log.Fatal(err)
	}
	// update current runtime configuration to the config file on exit.
	if *flConfigFile != "" {
		runtimeCfg := cfg
		// ensure we have the latest configuration from file.
		if currCfg, err := iprdconfig.NewIPRDConfigFromFile(*flConfigFile); err == nil {
			runtimeCfg = cfg.Merge(currCfg)
		}
		// persist actively suppressed devices if enabled
		if !runtimeCfg.DisableSuppression && runtimeCfg.PersistSuppressed {
			if len(manager.SuppressedDevices()) > 0 {
				runtimeCfg.IgnoredDevices = mergeSortedUnique(runtimeCfg.IgnoredDevices, manager.SuppressedDevices())
			}
		}
		if err := iprdconfig.WriteIPRDConfigToFile(runtimeCfg, *flConfigFile); err != nil {
			log.Error(err)
		}
		log.Info(fmt.Sprintf("wrote updated runtime config -> %s", *flConfigFile))
	}
	log.Info("exiting...")
}
