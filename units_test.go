package main

import (
	"encoding/binary"
	"testing"
	"time"
)

// --- baseline ---

func TestBaselineTrainingAndDeviation(t *testing.T) {
	b := newBaseline()
	b.begin(time.Second)
	if !b.isTraining() {
		t.Fatalf("debería estar entrenando")
	}
	b.execLearn("python", "sh")
	b.connLearn("python", "8.8.8.8:443")
	if b.execDeviation("python", "curl") {
		t.Fatalf("no debe juzgar durante el entrenamiento")
	}
	b.mu.Lock()
	b.training = false
	b.mu.Unlock()
	if !b.execDeviation("python", "curl") {
		t.Fatalf("curl es desviación para python")
	}
	if b.execDeviation("python", "sh") {
		t.Fatalf("sh fue aprendido, no es desviación")
	}
	if !b.hasLearned() {
		t.Fatalf("debería tener datos aprendidos")
	}
	if b.summary() == "" {
		t.Fatalf("summary vacío")
	}
}

func TestBaselineLearnedIPs(t *testing.T) {
	b := newBaseline()
	b.mu.Lock()
	b.training = true
	b.trainEnd = time.Now().Add(time.Second)
	b.mu.Unlock()
	b.connLearn("python", "8.8.8.8:443")
	b.connLearn("python", "unix:/tmp/sock") // no IPv4
	ips := b.learnedIPs()
	key := binary.BigEndian.Uint32([]byte{8, 8, 8, 8})
	if !ips[key] {
		t.Fatalf("debería incluir 8.8.8.8; ips=%v", ips)
	}
}

func TestEgressAllowIPsAndHelpers(t *testing.T) {
	old := egressAllow
	egressAllow = "8.8.8.8"
	defer func() { egressAllow = old }()

	ips := egressAllowIPs()
	key := binary.BigEndian.Uint32([]byte{8, 8, 8, 8})
	if len(ips) != 1 || ips[0] != key {
		t.Fatalf("egressAllowIPs = %v", ips)
	}
	if ipStrFromU32(key) != "8.8.8.8" {
		t.Fatalf("ipStrFromU32 = %q", ipStrFromU32(key))
	}
	if u32ToKey(key) != ([4]byte{8, 8, 8, 8}) {
		t.Fatalf("u32ToKey = %v", u32ToKey(key))
	}
}

func TestIsEgressAllowed(t *testing.T) {
	oldAll := egressAllowAll
	egressAllowAll = true
	defer func() { egressAllowAll = oldAll }()
	if !isEgressAllowed("anything") {
		t.Fatalf("con allow-all, todo está permitido")
	}
}

// --- clonal ---

func TestClonalObserve(t *testing.T) {
	c := &clonal{counts: map[string]int{}, mature: map[string]bool{}}
	for i := 0; i < 2; i++ {
		n, newly := c.observe("php", "antigen")
		if newly {
			t.Fatalf("no debe madurar antes de 3")
		}
		if i == 1 && n != 2 {
			t.Fatalf("n debería ser 2, got %d", n)
		}
	}
	n, newly := c.observe("php", "antigen")
	if !newly || n != 3 {
		t.Fatalf("debería madurar a los 3 (n=%d)", n)
	}
	if !c.isMature("antigen") {
		t.Fatalf("debería estar maduro")
	}
}

// --- correlador ---

func TestCorreladorObserve(t *testing.T) {
	c := &correlador{events: map[string][]time.Time{}}
	for i := 0; i < 3; i++ {
		if c.observe("php") {
			t.Fatalf("no debe alcanzar quórum antes de 4")
		}
	}
	if !c.observe("php") {
		t.Fatalf("debería alcanzar quórum a los 4")
	}
	if c.observe("") {
		t.Fatalf("clave vacía devuelve false")
	}
}

// --- limitador ---

func TestLimitadorAllowed(t *testing.T) {
	l := &limitador{m: map[string]time.Time{}}
	if !l.allowed("RULE", "proc") {
		t.Fatalf("primera alerta debe pasar")
	}
	if l.allowed("RULE", "proc") {
		t.Fatalf("duplicado en 2s debe suprimirse")
	}
	if !l.allowed("RULE", "otro") {
		t.Fatalf("proceso distinto debe pasar")
	}
}

// --- beacon ---

func TestBeaconTooFew(t *testing.T) {
	b := &beacon{flows: map[string][]time.Time{}}
	for i := 0; i < 4; i++ {
		if b.observeConnect("php", "dst") {
			t.Fatalf("no debe beaconear antes de 5 latidos")
		}
	}
}
