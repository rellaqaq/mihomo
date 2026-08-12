package config

import "testing"

func TestParseTunRejectsConflictingGSOModes(t *testing.T) {
	err := parseTun(RawTun{GSO: true, GSOTCP4Only: true}, &DNS{}, &General{})
	if err == nil || err.Error() != "tun.gso and tun.gso-tcp4-only are mutually exclusive" {
		t.Fatalf("parseTun() error = %v", err)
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
