package main

import (
	"encoding/binary"
	"testing"
)

// Construye un evento raw con el layout binario que produce probe.bpf.c y que
// consume handle(): header 44 bytes + comm/pcomm + campos por tipo.
func makeEvent(typ uint32, comm, pcomm string) []byte {
	raw := make([]byte, 256)
	le := binary.LittleEndian
	le.PutUint32(raw[0:4], typ)
	le.PutUint32(raw[4:8], 1234)  // pid
	le.PutUint32(raw[8:12], 1000) // ppid
	copy(raw[12:28], comm)
	copy(raw[28:44], pcomm)
	return raw
}

// exec benigno: comm/pcomm fuera de apps/shells -> no dispara detección, mide el
// camino steady-state (parseo + dispatch + baseline + checkBehavior).
func BenchmarkHandleExecBenign(b *testing.B) {
	raw := makeEvent(1, "cat", "systemd")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		handle(raw)
	}
}

// connect de exfil a destino no-loopback: dispara netIP + connClaim +
// emitProc(EXFIL_CONNECT_GENERAL) -> mide el costo de detección + JSON.
func BenchmarkHandleConnectExfil(b *testing.B) {
	raw := makeEvent(2, "curl", "systemd")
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
