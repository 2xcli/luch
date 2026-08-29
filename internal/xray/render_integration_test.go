package xray

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestGeneratedConfigsAcceptedByInstalledXray(t *testing.T) {
	if os.Getenv("LUCH_XRAY_INTEGRATION") != "1" {
		t.Skip("set LUCH_XRAY_INTEGRATION=1 to validate generated JSON with installed Xray")
	}
	executable, err := exec.LookPath("xray")
	if err != nil {
		t.Skip("xray is not installed in PATH")
	}
	links := map[string]string{
		"tcp none":        "vless://" + testUUID + "@example.test:443?security=none&type=tcp",
		"tcp reality":     "vless://" + testUUID + "@example.test:443?security=reality&type=tcp&flow=xtls-rprx-vision&fp=chrome&pbk=" + testPBK + "&sid=0123abcd&sni=edge.example",
		"websocket TLS":   "vless://" + testUUID + "@example.test:443?security=tls&type=ws&path=%2Fsocket&host=cdn.example&ed=2048",
		"grpc TLS":        "vless://" + testUUID + "@example.test:443?security=tls&type=grpc&serviceName=edge&mode=multi",
		"HTTPUpgrade TLS": "vless://" + testUUID + "@example.test:443?security=tls&type=httpupgrade&path=%2Fup&host=cdn.example",
		"XHTTP TLS":       "vless://" + testUUID + "@example.test:443?security=tls&type=xhttp&path=%2Fx&mode=stream-up",
		"mKCP":            "vless://" + testUUID + "@example.test:443?security=none&type=kcp&mtu=1350&tti=50",
	}
	for name, link := range links {
		t.Run(name, func(t *testing.T) {
			data, err := Render(endpoint(link), 18080)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "xray.json")
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			command := exec.Command(executable, "run", "-test", "-c", path)
			if output, err := command.CombinedOutput(); err != nil {
				t.Fatalf("Xray rejected generated config: %v\n%s", err, output)
			}
		})
	}
}

func TestGeneratedTUNConfigAcceptedByInstalledXray(t *testing.T) {
	if os.Getenv("LUCH_XRAY_INTEGRATION") != "1" {
		t.Skip("set LUCH_XRAY_INTEGRATION=1 to validate generated JSON with installed Xray")
	}
	executable, err := exec.LookPath("xray")
	if err != nil {
		t.Skip("xray is not installed in PATH")
	}
	data, err := RenderTUN(
		endpoint("vless://"+testUUID+"@example.test:443?security=tls&type=tcp"),
		18080,
		TUNRenderOptions{InterfaceName: "luch0", MTU: 1500, PhysicalInterface: "eth0"},
	)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "xray-tun.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	protobufPath := filepath.Join(t.TempDir(), "xray-tun.pb")
	command := exec.Command(executable, "convert", "pb", "-outpbfile", protobufPath, path)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("Xray rejected generated TUN schema: %v\n%s", err, output)
	}
}
