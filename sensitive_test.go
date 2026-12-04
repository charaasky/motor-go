package main

import "testing"

func sensitiveAlerts(t *testing.T, comm, fname string, write bool) []alert {
	t.Helper()
	return captureAlerts(t, func() { checkSensitive(comm, nextTestPid(), fname, write) })
}

func TestSensitivePersistenciaSsh(t *testing.T) {
	alerts := sensitiveAlerts(t, "bash", "/home/u/.ssh/authorized_keys", true)
	if !ruleFired(alerts, "PERSISTENCIA_SSH (T1098.004)") {
		t.Fatalf("PERSISTENCIA_SSH no disparó; alerts=%+v", alerts)
	}
}

func TestSensitiveCredCloud(t *testing.T) {
	alerts := sensitiveAlerts(t, "cat", "/home/u/.aws/credentials", false)
	if !ruleFired(alerts, "CRED_CLOUD (T1552)") {
		t.Fatalf("CRED_CLOUD no disparó; alerts=%+v", alerts)
	}
}

func TestSensitiveCredenciales(t *testing.T) {
	alerts := sensitiveAlerts(t, "cat", "/home/u/.netrc", false)
	if !ruleFired(alerts, "CREDENCIALES") {
		t.Fatalf("CREDENCIALES no disparó; alerts=%+v", alerts)
	}
}

func TestSensitiveCloudWrite(t *testing.T) {
	alerts := sensitiveAlerts(t, "bash", "/home/u/.aws/credentials", true)
	if !ruleFired(alerts, "CREDENCIALES_CLOUD_WRITE (T1136.003)") {
		t.Fatalf("CREDENCIALES_CLOUD_WRITE no disparó; alerts=%+v", alerts)
	}
}

func TestSensitiveBrowserCred(t *testing.T) {
	alerts := sensitiveAlerts(t, "cat", "/home/u/.mozilla/firefox/abc/logins.json", false)
	if !ruleFired(alerts, "CREDENCIALES_NAVEGADOR (T1555.003)") {
		t.Fatalf("CREDENCIALES_NAVEGADOR no disparó; alerts=%+v", alerts)
	}
}

func TestSensitiveVaultCred(t *testing.T) {
	alerts := sensitiveAlerts(t, "cat", "/home/u/passwords.kdbx", false)
	if !ruleFired(alerts, "CREDENCIALES_VAULT (T1555.004)") {
		t.Fatalf("CREDENCIALES_VAULT no disparó; alerts=%+v", alerts)
	}
}

func TestSensitiveCron(t *testing.T) {
	alerts := sensitiveAlerts(t, "bash", "/etc/cron.d/evil", true)
	if !ruleFired(alerts, "PERSISTENCIA_CRON (T1053)") {
		t.Fatalf("PERSISTENCIA_CRON no disparó; alerts=%+v", alerts)
	}
}

func TestSensitiveSystemdTimer(t *testing.T) {
	alerts := sensitiveAlerts(t, "bash", "/etc/systemd/system/evil.timer", true)
	if !ruleFired(alerts, "TAREA_PROGRAMADA (T1053.006)") {
		t.Fatalf("TAREA_PROGRAMADA no disparó; alerts=%+v", alerts)
	}
}

func TestSensitiveSystemdService(t *testing.T) {
	alerts := sensitiveAlerts(t, "bash", "/etc/systemd/system/evil.service", true)
	if !ruleFired(alerts, "PERSISTENCIA_SERVICIO (T1543)") {
		t.Fatalf("PERSISTENCIA_SERVICIO no disparó; alerts=%+v", alerts)
	}
}

func TestSensitiveBrowserExt(t *testing.T) {
	alerts := sensitiveAlerts(t, "bash", "/home/u/ext.xpi", true)
	if !ruleFired(alerts, "NAVEGADOR_EXT (T1176)") {
		t.Fatalf("NAVEGADOR_EXT no disparó; alerts=%+v", alerts)
	}
}

func TestSensitivePathPlant(t *testing.T) {
	alerts := sensitiveAlerts(t, "bash", "/usr/local/bin/foo", true)
	if !ruleFired(alerts, "PATH_PLANT (T1574.007)") {
		t.Fatalf("PATH_PLANT no disparó; alerts=%+v", alerts)
	}
}
