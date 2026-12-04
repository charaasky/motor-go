package main

import "testing"

// Batería inicial de tests de detección: fixture de evento → regla disparada.
// Cada test usa un pid distinto para no colisionar en los mapas de dedupe
// (connSeen/fopenSeen) ni en pidApp.

func TestDetectShellRCE(t *testing.T) {
	raw := makeEvent(1, 1001, "sh", "python3")
	alerts := captureAlerts(t, func() { handle(raw) })
	if !ruleFired(alerts, "SHELL (RCE) (T1059/T1190)") {
		t.Fatalf("SHELL (RCE) no disparó; alerts=%+v", alerts)
	}
}

func TestDetectDockerCLI(t *testing.T) {
	raw := makeEvent(1, 1002, "docker", "node")
	alerts := captureAlerts(t, func() { handle(raw) })
	if !ruleFired(alerts, "DOCKER_CLI") {
		t.Fatalf("DOCKER_CLI no disparó; alerts=%+v", alerts)
	}
}

func TestDetectUnexpectedProcess(t *testing.T) {
	raw := makeEvent(1, 1003, "foobar", "php")
	alerts := captureAlerts(t, func() { handle(raw) })
	if !ruleFired(alerts, "APP_PROCESO_INESPERADO") {
		t.Fatalf("APP_PROCESO_INESPERADO no disparó; alerts=%+v", alerts)
	}
}

func TestDetectExfilConnectGeneral(t *testing.T) {
	raw := makeEvent(2, 1004, "curl", "systemd")
	setConnect(raw, 2, 443, 8, 8, 8, 8)
	alerts := captureAlerts(t, func() { handle(raw) })
	if !ruleFired(alerts, "EXFIL_CONNECT_GENERAL") {
		t.Fatalf("EXFIL_CONNECT_GENERAL no disparó; alerts=%+v", alerts)
	}
}

func TestConnectLoopbackSuppressed(t *testing.T) {
	raw := makeEvent(2, 1005, "curl", "systemd")
	setConnect(raw, 2, 443, 127, 0, 0, 1)
	alerts := captureAlerts(t, func() { handle(raw) })
	if ruleFired(alerts, "EXFIL_CONNECT_GENERAL") {
		t.Fatalf("loopback no debería disparar exfil; alerts=%+v", alerts)
	}
}

func TestConnectPort53Suppressed(t *testing.T) {
	raw := makeEvent(2, 1006, "curl", "systemd")
	setConnect(raw, 2, 53, 8, 8, 8, 8) // DNS: no es exfil por connect
	alerts := captureAlerts(t, func() { handle(raw) })
	if ruleFired(alerts, "EXFIL_CONNECT_GENERAL") {
		t.Fatalf("puerto 53 no debería disparar exfil; alerts=%+v", alerts)
	}
}

func TestDetectDockerSockUnix(t *testing.T) {
	raw := makeEvent(2, 1007, "php", "systemd")
	binaryLE := []byte{1, 0} // family = 1 (AF_UNIX) en little-endian
	raw[44], raw[45] = binaryLE[0], binaryLE[1]
	copy(raw[92:252], "/var/run/docker.sock")
	alerts := captureAlerts(t, func() { handle(raw) })
	if !ruleFired(alerts, "DOCKER_SOCK (T1611)") {
		t.Fatalf("DOCKER_SOCK no disparó; alerts=%+v", alerts)
	}
}

func TestDetectMmapRWX(t *testing.T) {
	raw := makeEvent(3, 1008, "python3", "systemd")
	alerts := captureAlerts(t, func() { handle(raw) })
	if !ruleFired(alerts, "MMAP_RWX") {
		t.Fatalf("MMAP_RWX no disparó; alerts=%+v", alerts)
	}
}

func TestDetectPtrace(t *testing.T) {
	raw := makeEvent(4, 1009, "gdb", "systemd")
	binaryLE := []byte{1, 0, 0, 0, 0, 0, 0, 0} // req = 1 (≠ PTRACE_TRACEME)
	copy(raw[80:88], binaryLE)
	alerts := captureAlerts(t, func() { handle(raw) })
	if !ruleFired(alerts, "PTRACE (inyección T1055)") {
		t.Fatalf("PTRACE no disparó; alerts=%+v", alerts)
	}
}

func TestDetectAccountDiscovery(t *testing.T) {
	raw := makeEvent(5, 1010, "cat", "systemd")
	setOpenat(raw, "/etc/passwd", false)
	alerts := captureAlerts(t, func() { handle(raw) })
	if !ruleFired(alerts, "ACCOUNT_DISCOVERY (T1087/T1033)") {
		t.Fatalf("ACCOUNT_DISCOVERY no disparó; alerts=%+v", alerts)
	}
}

func TestDetectSshKeys(t *testing.T) {
	raw := makeEvent(5, 1011, "cat", "systemd")
	setOpenat(raw, "/home/user/.ssh/id_rsa", false)
	alerts := captureAlerts(t, func() { handle(raw) })
	if !ruleFired(alerts, "CRED_SSH_KEYS (T1552.004)") {
		t.Fatalf("CRED_SSH_KEYS no disparó; alerts=%+v", alerts)
	}
}

func TestDetectSnifferRed(t *testing.T) {
	raw := makeEvent(11, 1012, "tcpdump", "systemd")
	binaryLE := []byte{17, 0} // family = 17 (AF_PACKET)
	raw[44], raw[45] = binaryLE[0], binaryLE[1]
	alerts := captureAlerts(t, func() { handle(raw) })
	if !ruleFired(alerts, "SNIFFER_RED (T1040)") {
		t.Fatalf("SNIFFER_RED no disparó; alerts=%+v", alerts)
	}
}

func TestDetectMemfd(t *testing.T) {
	raw := makeEvent(7, 1013, "python3", "systemd")
	copy(raw[92:252], "memfd:shm")
	alerts := captureAlerts(t, func() { handle(raw) })
	if !ruleFired(alerts, "FILELESS_MEMFD (T1620)") {
		t.Fatalf("FILELESS_MEMFD no disparó; alerts=%+v", alerts)
	}
}

func TestDetectLDPreloadEnv(t *testing.T) {
	raw := makeEvent(1, 1014, "python3", "systemd")
	raw = setEnv(raw, []byte("LD_PRELOAD=/tmp/evil.so\x00"))
	alerts := captureAlerts(t, func() { handle(raw) })
	if !ruleFired(alerts, "LD_PRELOAD_SET (T1574.006)") {
		t.Fatalf("LD_PRELOAD_SET no disparó; alerts=%+v", alerts)
	}
}
