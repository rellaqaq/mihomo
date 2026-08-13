package config

import (
	"net/netip"
	"testing"
)

func TestParseTunRejectsConflictingGSOModes(t *testing.T) {
	tests := []RawTun{
		{GSO: true, GSOTCP4Only: true},
		{GSO: true, GSOTCPOnly: true},
		{GSOTCP4Only: true, GSOTCPOnly: true},
		{GSO: true, GSOTCP4Only: true, GSOTCPOnly: true},
	}
	for _, rawTun := range tests {
		err := parseTun(rawTun, &DNS{}, &General{})
		if err == nil || err.Error() != "tun.gso, tun.gso-tcp4-only, and tun.gso-tcp-only are mutually exclusive" {
			t.Fatalf("parseTun(%+v) error = %v", rawTun, err)
		}
	}
}

func TestParseTunPropagatesTCPOnlyGSO(t *testing.T) {
	general := &General{}
	err := parseTun(RawTun{GSOTCPOnly: true}, &DNS{}, general)
	if err != nil {
		t.Fatalf("parseTun() error = %v", err)
	}
	if !general.Tun.GSOTCPOnly || general.Tun.GSO || general.Tun.GSOTCP4Only {
		t.Fatalf("unexpected GSO modes: gso=%t gso-tcp4-only=%t gso-tcp-only=%t", general.Tun.GSO, general.Tun.GSOTCP4Only, general.Tun.GSOTCPOnly)
	}
}

func TestParseTunPropagatesTCP4OnlyGSO(t *testing.T) {
	general := &General{}
	err := parseTun(RawTun{GSOTCP4Only: true}, &DNS{}, general)
	if err != nil {
		t.Fatalf("parseTun() error = %v", err)
	}
	if !general.Tun.GSOTCP4Only || general.Tun.GSO {
		t.Fatalf("unexpected GSO modes: gso=%t gso-tcp4-only=%t", general.Tun.GSO, general.Tun.GSOTCP4Only)
	}
}

func TestParseTunRejectsUnpairedUDPGSO(t *testing.T) {
	tests := []struct {
		name   string
		rawTun RawTun
		want   string
	}{
		{name: "without TCP-only", rawTun: RawTun{GSOPairedUDP: true}, want: "tun.gso-udp requires tun.gso-tcp-only"},
		{name: "without IPv6", rawTun: RawTun{GSOTCPOnly: true, GSOPairedUDP: true}, want: "tun.gso-udp requires IPv4 and IPv6 TUN addresses"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := parseTun(test.rawTun, &DNS{}, &General{})
			if err == nil || err.Error() != test.want {
				t.Fatalf("parseTun() error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestParseTunPropagatesPairedUDPGSO(t *testing.T) {
	general := &General{}
	rawTun := RawTun{
		GSOTCPOnly:   true,
		GSOPairedUDP: true,
		Inet6Address: []netip.Prefix{netip.MustParsePrefix("fdfe:dcba:9876::1/126")},
	}
	if err := parseTun(rawTun, &DNS{}, general); err != nil {
		t.Fatalf("parseTun() error = %v", err)
	}
	if !general.Tun.GSOTCPOnly || !general.Tun.GSOPairedUDP || general.Tun.GSO || general.Tun.GSOTCP4Only {
		t.Fatalf("unexpected GSO modes: gso=%t gso-tcp4-only=%t gso-tcp-only=%t gso-udp=%t", general.Tun.GSO, general.Tun.GSOTCP4Only, general.Tun.GSOTCPOnly, general.Tun.GSOPairedUDP)
	}
}
