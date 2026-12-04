package main

import (
	"encoding/binary"
	"testing"
)

// makeEvent construye un evento raw con el layout binario que consume handle().
// typ: tipo de evento (1=exec, 2=connect, 3=mmap, 4=ptrace, 5=openat, ...).
func makeEvent(typ, pid uint32, comm, pcomm string) []byte {
	raw := make([]byte, 256)
	le := binary.LittleEndian
	le.PutUint32(raw[0:4], typ)
	le.PutUint32(raw[4:8], pid)
	le.PutUint32(raw[8:12], 1000) // ppid
	copy(raw[12:28], comm)
	copy(raw[28:44], pcomm)
	return raw
}

// setConnect fija family (LE), port (BE) y addr IPv4 en un evento connect/udp.
func setConnect(raw []byte, family, port uint16, a, b, c, d byte) {
	binary.LittleEndian.PutUint16(raw[44:46], family)
	binary.BigEndian.PutUint16(raw[46:48], port)
	raw[48], raw[49], raw[50], raw[51] = a, b, c, d
}

// setOpenat fija fname (offset 92) y flags (offset 80) en un evento openat.
func setOpenat(raw []byte, fname string, write bool) {
	copy(raw[92:252], fname)
	flags := uint64(0)
	if write {
		flags = 1 // O_WRONLY
	}
	binary.LittleEndian.PutUint64(raw[80:88], flags)
}

// setEnv anexa un entorno NUL-separado al evento exec y fija envLen.
func setEnv(raw, env []byte) []byte {
	raw = append(raw, env...)
	binary.LittleEndian.PutUint64(raw[64:72], uint64(len(env)))
	return raw
}

// alert es una detección capturada por emitHook.
type alert struct {
	rule  string
	proc  string
	pid   uint32
	extra string
}

// captureAlerts ejecuta fn con el emitHook de test y devuelve las detecciones.
func captureAlerts(t *testing.T, fn func()) []alert {
	t.Helper()
	prev := emitHook
	defer func() { emitHook = prev }()
	var got []alert
	emitHook = func(rule, proc string, pid uint32, extra string) {
		got = append(got, alert{rule: rule, proc: proc, pid: pid, extra: extra})
	}
	fn()
	return got
}

// ruleFired indica si la regla aparece en las detecciones capturadas.
func ruleFired(alerts []alert, rule string) bool {
	for _, a := range alerts {
		if a.rule == rule {
			return true
		}
	}
	return false
}

// setU16 fija un uint16 little-endian en raw[off:off+2].
func setU16(raw []byte, off int, v uint16) {
	binary.LittleEndian.PutUint16(raw[off:off+2], v)
}

// setU32 fija un uint32 little-endian en raw[off:off+4].
func setU32(raw []byte, off int, v uint32) {
	binary.LittleEndian.PutUint32(raw[off:off+4], v)
}

// nextTestPid devuelve un pid único para no colisionar en los mapas globales.
var testSeq uint32 = 90000

func nextTestPid() uint32 {
	testSeq++
	return testSeq
}

// makeLSMEvent construye un evento LSM (304 bytes) que consume handleLSMEvent.
func makeLSMEvent(typ, pid uint32, comm string) []byte {
	raw := make([]byte, 304)
	binary.LittleEndian.PutUint32(raw[0:4], typ)
	binary.LittleEndian.PutUint32(raw[4:8], pid)
	copy(raw[8:24], comm)
	return raw
}
