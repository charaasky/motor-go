package main

import "testing"

func TestDnsName(t *testing.T) {
	wire := []byte{3, 'w', 'w', 'w', 6, 'g', 'o', 'o', 'g', 'l', 'e', 3, 'c', 'o', 'm', 0}
	if got := dnsName(wire); got != "www.google.com" {
		t.Fatalf("dnsName = %q, esperaba www.google.com", got)
	}
}

func TestLooksEncodedLabel(t *testing.T) {
	if !looksEncodedLabel("23456789abcdef01") {
		t.Fatalf("esperaba true para label base32-like")
	}
	if looksEncodedLabel("hello-world") {
		t.Fatalf("esperaba false para texto con guiones")
	}
}

func TestDnsEntropyHit(t *testing.T) {
	pid := nextTestPid()
	if dnsEntropyHit(pid) {
		t.Fatalf("primer hit debe ser false")
	}
	if !dnsEntropyHit(pid) {
		t.Fatalf("segundo hit debe ser true")
	}
}

func TestDnsTxidHit(t *testing.T) {
	pid := nextTestPid()
	if dnsTxidHit(pid) {
		t.Fatalf("primer hit debe ser false")
	}
	if !dnsTxidHit(pid) {
		t.Fatalf("segundo hit debe ser true")
	}
}

func TestDnsExfilLongLabel(t *testing.T) {
	alerts := captureAlerts(t, func() {
		checkDnsExfil("python3", nextTestPid(), "aaaaaaaaaaaaaaaaaaaa.com", 0)
	})
	if !ruleFired(alerts, "DNS_EXFIL (T1048.003)") {
		t.Fatalf("DNS_EXFIL no disparó; alerts=%+v", alerts)
	}
}

func TestDnsExfilTxidCovert(t *testing.T) {
	pid := nextTestPid()
	alerts := captureAlerts(t, func() {
		checkDnsExfil("python3", pid, "a.com", 0x4141) // txid 'AA' ambos imprimibles
		checkDnsExfil("python3", pid, "a.com", 0x4141)
	})
	if !ruleFired(alerts, "DNS_TXID_COVERT (T1048.003)") {
		t.Fatalf("DNS_TXID_COVERT no disparó; alerts=%+v", alerts)
	}
}

func TestDnsExfilEntropy(t *testing.T) {
	pid := nextTestPid()
	alerts := captureAlerts(t, func() {
		checkDnsExfil("python3", pid, "23456789abcdef.com", 0)
		checkDnsExfil("python3", pid, "23456789abcdef.com", 0)
	})
	if !ruleFired(alerts, "DNS_EXFIL_ENTROPY (T1048.003)") {
		t.Fatalf("DNS_EXFIL_ENTROPY no disparó; alerts=%+v", alerts)
	}
}

func TestDnsExfilDga(t *testing.T) {
	pid := nextTestPid()
	alerts := captureAlerts(t, func() {
		for _, sub := range []string{"a1", "a2", "a3", "a4", "a5", "a6"} {
			checkDnsExfil("python3", pid, sub+".example.com", 0)
		}
	})
	if !ruleFired(alerts, "DNS_DGA_RAIZ (T1568.002)") {
		t.Fatalf("DNS_DGA_RAIZ no disparó; alerts=%+v", alerts)
	}
}

func TestDnsRateFlood(t *testing.T) {
	pid := nextTestPid()
	alerts := captureAlerts(t, func() {
		for i := 0; i < 30; i++ {
			checkDnsRate("python3", pid)
		}
	})
	if !ruleFired(alerts, "DNS_QUERY_FLOOD (T1048.003)") {
		t.Fatalf("DNS_QUERY_FLOOD no disparó; alerts=%+v", alerts)
	}
}
