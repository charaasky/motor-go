package main

import (
	"encoding/binary"
	"testing"
)

func TestLSMFileOpenDataWipe(t *testing.T) {
	raw := makeLSMEvent(2, nextTestPid(), "bash")
	setU16(raw, 26, 2) // f_mode FMODE_WRITE
	copy(raw[48:304], "/dev/sda1")
	alerts := captureAlerts(t, func() { handleLSMEvent(raw) })
	if !ruleFired(alerts, "DATA_WIPE (T1485)") {
		t.Fatalf("DATA_WIPE no disparó; alerts=%+v", alerts)
	}
}

func TestLSMFileOpenKernelMem(t *testing.T) {
	raw := makeLSMEvent(2, nextTestPid(), "bash")
	copy(raw[48:304], "/dev/mem")
	alerts := captureAlerts(t, func() { handleLSMEvent(raw) })
	if !ruleFired(alerts, "KERNEL_MEM_ACCESS (T1611/escape)") {
		t.Fatalf("KERNEL_MEM_ACCESS no disparó; alerts=%+v", alerts)
	}
}

func TestLSMFileOpenEvidenceWipe(t *testing.T) {
	raw := makeLSMEvent(2, nextTestPid(), "bash")
	setU16(raw, 26, 2) // write
	setU16(raw, 28, 1) // O_TRUNC
	copy(raw[48:304], "/var/log/auth.log")
	alerts := captureAlerts(t, func() { handleLSMEvent(raw) })
	if !ruleFired(alerts, "LIMPIEZA_EVIDENCIA (T1070)") {
		t.Fatalf("LIMPIEZA_EVIDENCIA no disparó; alerts=%+v", alerts)
	}
}

func TestLSMFileOpenSensitiveRead(t *testing.T) {
	raw := makeLSMEvent(2, nextTestPid(), "cat")
	copy(raw[48:304], "/etc/shadow")
	alerts := captureAlerts(t, func() { handleLSMEvent(raw) })
	if !ruleFired(alerts, "LECTURA_SENSIBLE") {
		t.Fatalf("LECTURA_SENSIBLE no disparó; alerts=%+v", alerts)
	}
}

func TestLSMUdpSendto(t *testing.T) {
	raw := makeLSMEvent(14, nextTestPid(), "python3")
	setU16(raw, 24, 2)                          // family AF_INET
	binary.BigEndian.PutUint16(raw[26:28], 443) // dstPort BE
	raw[32], raw[33], raw[34], raw[35] = 8, 8, 8, 8
	alerts := captureAlerts(t, func() { handleLSMEvent(raw) })
	if !ruleFired(alerts, "EXFIL_UDP_SENDTO_LSM (T1048)") {
		t.Fatalf("EXFIL_UDP_SENDTO_LSM no disparó; alerts=%+v", alerts)
	}
}

// --- helpers puros de LSM ---

func TestIsBimodal(t *testing.T) {
	bimodal := []float64{0.001, 0.002, 0.003, 0.004, 0.5, 0.501, 0.502, 0.503, 0.504}
	if !isBimodal(bimodal) {
		t.Fatalf("esperaba bimodal=true")
	}
	flat := []float64{0.001, 0.002, 0.003, 0.004, 0.005, 0.006, 0.007, 0.008, 0.009}
	if isBimodal(flat) {
		t.Fatalf("esperaba bimodal=false para intervalos planos")
	}
}

func TestIsBytecodeCache(t *testing.T) {
	for _, p := range []string{"/app/__pycache__/x.pyc", "/app/x.pyc", "/app/x.pyc.123"} {
		if !isBytecodeCache(p) {
			t.Fatalf("esperaba bytecode-cache para %q", p)
		}
	}
	if isBytecodeCache("/app/data.txt") {
		t.Fatalf("no debería ser bytecode-cache")
	}
}

func TestCheckMassWrite(t *testing.T) {
	pid := nextTestPid()
	for i := 0; i < 20; i++ {
		n, hit := checkMassWrite(pid, string(rune('a'+i))+"/f"+string(rune('0'+i%10)))
		if i < 19 && hit {
			t.Fatalf("no debería alertar antes de 20 archivos (i=%d)", i)
		}
		if i == 19 && (!hit || n < 20) {
			t.Fatalf("debería alertar a los 20 archivos (n=%d)", n)
		}
	}
}

func TestCheckRawFlood(t *testing.T) {
	pid := nextTestPid()
	for i := 0; i < 29; i++ {
		if checkRawFlood(pid) {
			t.Fatalf("no debería alertar antes de 30 (i=%d)", i)
		}
	}
	if !checkRawFlood(pid) {
		t.Fatalf("debería alertar a los 30 envíos")
	}
}

func TestLooksBase32ICMP(t *testing.T) {
	// token base32 (sin vocales): debe dar true
	if !looksBase32ICMP("234567234567234567234567") {
		t.Fatalf("esperaba true para token base32")
	}
	// texto con vocales altas: debe dar false
	if looksBase32ICMP("aeiouaeiouaeiouaeiouaeiou") {
		t.Fatalf("esperaba false para texto con vocales")
	}
	// corto: false
	if looksBase32ICMP("abc") {
		t.Fatalf("esperaba false para token corto")
	}
}

func TestCheckIcmpLength(t *testing.T) {
	pid := nextTestPid()
	for i, plen := range []uint16{10, 20, 30, 40} {
		n, hit := checkIcmpLength(pid, plen)
		if i < 3 && hit {
			t.Fatalf("no debería alertar antes de 4 tamaños")
		}
		if i == 3 && (!hit || n < 4) {
			t.Fatalf("debería alertar a los 4 tamaños (n=%d)", n)
		}
	}
}

func TestDropperCorrelation(t *testing.T) {
	pid := nextTestPid()
	recordDropperWrite("/tmp/evil")
	alerts := captureAlerts(t, func() { checkDropper(pid, "sh", "/tmp/evil", true) })
	if !ruleFired(alerts, "DROPPER (T1105)") {
		t.Fatalf("DROPPER no disparó; alerts=%+v", alerts)
	}
}
