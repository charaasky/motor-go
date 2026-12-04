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

// --- Reglas de escritura / lectura de rutas sensibles (checkSensitive) ---

func TestDetectWebshell(t *testing.T) {
	raw := makeEvent(5, 2001, "php", "systemd")
	setOpenat(raw, "/var/www/shell.php", true)
	alerts := captureAlerts(t, func() { handle(raw) })
	if !ruleFired(alerts, "WEBSHELL (T1505.003)") {
		t.Fatalf("WEBSHELL no disparó; alerts=%+v", alerts)
	}
}

func TestDetectMasquerading(t *testing.T) {
	raw := makeEvent(5, 2002, "bash", "systemd")
	setOpenat(raw, "/usr/bin/sudo", true)
	alerts := captureAlerts(t, func() { handle(raw) })
	if !ruleFired(alerts, "MASQUERADING (T1036.005)") {
		t.Fatalf("MASQUERADING no disparó; alerts=%+v", alerts)
	}
}

func TestDetectSudoers(t *testing.T) {
	raw := makeEvent(5, 2003, "bash", "systemd")
	setOpenat(raw, "/etc/sudoers", true)
	alerts := captureAlerts(t, func() { handle(raw) })
	if !ruleFired(alerts, "SUDOERS_MODIFICACION (T1548.003)") {
		t.Fatalf("SUDOERS_MODIFICACION no disparó; alerts=%+v", alerts)
	}
}

func TestDetectAccountCreation(t *testing.T) {
	raw := makeEvent(5, 2004, "bash", "systemd")
	setOpenat(raw, "/etc/passwd", true)
	alerts := captureAlerts(t, func() { handle(raw) })
	if !ruleFired(alerts, "CREACION_CUENTA (T1136.001)") {
		t.Fatalf("CREACION_CUENTA no disparó; alerts=%+v", alerts)
	}
}

func TestDetectResolverHijack(t *testing.T) {
	raw := makeEvent(5, 2005, "bash", "systemd")
	setOpenat(raw, "/etc/hosts", true)
	alerts := captureAlerts(t, func() { handle(raw) })
	if !ruleFired(alerts, "RESOLVER_HIJACK (T1557)") {
		t.Fatalf("RESOLVER_HIJACK no disparó; alerts=%+v", alerts)
	}
}

func TestDetectCredHistorial(t *testing.T) {
	raw := makeEvent(5, 2006, "cat", "systemd")
	setOpenat(raw, "/root/.bash_history", false)
	alerts := captureAlerts(t, func() { handle(raw) })
	if !ruleFired(alerts, "CRED_HISTORIAL (T1552.003)") {
		t.Fatalf("CRED_HISTORIAL no disparó; alerts=%+v", alerts)
	}
}

func TestDetectKnownHosts(t *testing.T) {
	raw := makeEvent(5, 2007, "cat", "systemd")
	setOpenat(raw, "/home/user/.ssh/known_hosts", false)
	alerts := captureAlerts(t, func() { handle(raw) })
	if !ruleFired(alerts, "KNOWN_HOSTS_ENUM (T1018)") {
		t.Fatalf("KNOWN_HOSTS_ENUM no disparó; alerts=%+v", alerts)
	}
}

func TestDetectContainerDiscovery(t *testing.T) {
	raw := makeEvent(5, 2008, "cat", "systemd")
	setOpenat(raw, "/.dockerenv", false)
	alerts := captureAlerts(t, func() { handle(raw) })
	if !ruleFired(alerts, "CONTAINER_DISCOVERY (T1613)") {
		t.Fatalf("CONTAINER_DISCOVERY no disparó; alerts=%+v", alerts)
	}
}

func TestDetectDiscoverySensible(t *testing.T) {
	raw := makeEvent(5, 2009, "cat", "systemd")
	setOpenat(raw, "/etc/os-release", false)
	alerts := captureAlerts(t, func() { handle(raw) })
	if !ruleFired(alerts, "DISCOVERY_SENSIBLE (T1082/T1087)") {
		t.Fatalf("DISCOVERY_SENSIBLE no disparó; alerts=%+v", alerts)
	}
}

func TestDetectCaptureInput(t *testing.T) {
	raw := makeEvent(5, 2010, "cat", "systemd")
	setOpenat(raw, "/dev/input/event0", false)
	alerts := captureAlerts(t, func() { handle(raw) })
	if !ruleFired(alerts, "CAPTURA_INPUT (T1056.001)") {
		t.Fatalf("CAPTURA_INPUT no disparó; alerts=%+v", alerts)
	}
}

// --- Otros tipos de evento ---

func TestDetectExfilConnectApp(t *testing.T) {
	raw := makeEvent(2, 2011, "python3", "systemd")
	setConnect(raw, 2, 443, 8, 8, 8, 8)
	alerts := captureAlerts(t, func() { handle(raw) })
	if !ruleFired(alerts, "EXFIL_CONNECT") {
		t.Fatalf("EXFIL_CONNECT no disparó; alerts=%+v", alerts)
	}
}

func TestDetectUdpSendto(t *testing.T) {
	raw := makeEvent(10, 2012, "python3", "systemd")
	setConnect(raw, 2, 1234, 8, 8, 8, 8)
	alerts := captureAlerts(t, func() { handle(raw) })
	if !ruleFired(alerts, "EXFIL_UDP_SENDTO (T1048)") {
		t.Fatalf("EXFIL_UDP_SENDTO no disparó; alerts=%+v", alerts)
	}
}

func TestDetectProcessVmWritev(t *testing.T) {
	raw := makeEvent(8, 2013, "python3", "systemd")
	setU32(raw, 88, 2000) // target distinto de pid
	alerts := captureAlerts(t, func() { handle(raw) })
	if !ruleFired(alerts, "MEMORIA_AJENA_WRITEV (T1055)") {
		t.Fatalf("MEMORIA_AJENA_WRITEV no disparó; alerts=%+v", alerts)
	}
}

func TestDetectProcessVmReadv(t *testing.T) {
	raw := makeEvent(12, 2014, "python3", "systemd")
	setU32(raw, 88, 2000)
	alerts := captureAlerts(t, func() { handle(raw) })
	if !ruleFired(alerts, "LECTURA_MEMORIA_AJENA (T1003)") {
		t.Fatalf("LECTURA_MEMORIA_AJENA no disparó; alerts=%+v", alerts)
	}
}

func TestDetectTimestomp(t *testing.T) {
	raw := makeEvent(9, 2015, "touch", "systemd")
	copy(raw[92:252], "/tmp/foo")
	alerts := captureAlerts(t, func() { handle(raw) })
	if !ruleFired(alerts, "TIMESTOMP (T1070.006)") {
		t.Fatalf("TIMESTOMP no disparó; alerts=%+v", alerts)
	}
}

func TestDetectRawSocket(t *testing.T) {
	raw := makeEvent(11, 2016, "python3", "systemd")
	setU16(raw, 44, 2) // AF_INET (no AF_PACKET) -> SOCK_RAW
	alerts := captureAlerts(t, func() { handle(raw) })
	if !ruleFired(alerts, "RAW_SOCKET_CREACION (T1040/T1095)") {
		t.Fatalf("RAW_SOCKET_CREACION no disparó; alerts=%+v", alerts)
	}
}

// --- Reglas de checkBehavior (exec) ---

func TestDetectScanningTool(t *testing.T) {
	raw := makeEvent(1, 2017, "nmap", "systemd")
	alerts := captureAlerts(t, func() { handle(raw) })
	if !ruleFired(alerts, "SCANNING_TOOL (T1595/T1018/T1590)") {
		t.Fatalf("SCANNING_TOOL no disparó; alerts=%+v", alerts)
	}
}

func TestDetectBannerGrab(t *testing.T) {
	raw := makeEvent(1, 2018, "telnet", "systemd")
	alerts := captureAlerts(t, func() { handle(raw) })
	if !ruleFired(alerts, "BANNER_GRAB (T1595.002)") {
		t.Fatalf("BANNER_GRAB no disparó; alerts=%+v", alerts)
	}
}
