package main

import (
	"encoding/binary"
	"testing"
)

// exec benigno: comm/pcomm fuera de apps/shells -> no dispara detección, mide el
// camino steady-state (parseo + dispatch + baseline + checkBehavior).
func BenchmarkHandleExecBenign(b *testing.B) {
	raw := makeEvent(1, 1234, "cat", "systemd")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		handle(raw)
	}
}

// connect de exfil a destino no-loopback: dispara netIP + connClaim +
// emitProc(EXFIL_CONNECT_GENERAL) -> mide el costo de detección + JSON.
func BenchmarkHandleConnectExfil(b *testing.B) {
	raw := makeEvent(2, 1234, "curl", "systemd")
	le := binary.LittleEndian
	le.PutUint16(raw[44:46], 2) // AF_INET
	binary.BigEndian.PutUint16(raw[46:48], 443)
	raw[48], raw[49], raw[50], raw[51] = 8, 8, 8, 8 // 8.8.8.8
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		handle(raw)
	}
}

func BenchmarkCstr(b *testing.B) {
	buf := make([]byte, 16)
	copy(buf, "python3\x00rest")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = cstr(buf)
	}
}

func BenchmarkNetIP(b *testing.B) {
	addr := []byte{8, 8, 8, 8}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = netIP(2, addr)
	}
}
