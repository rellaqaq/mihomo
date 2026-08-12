package config

import "testing"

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
