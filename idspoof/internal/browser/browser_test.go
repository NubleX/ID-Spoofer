package browser

import (
	"runtime"
	"strings"
	"testing"
)

func TestUserJS(t *testing.T) {
	other := "windows"
	if runtime.GOOS == "windows" {
		other = "macos"
	}
	js, err := UserJS(Options{Persona: other, Version: "153", Proxy: "127.0.0.1:11080", Fonts: []string{"Arial"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{looks[other].ua + "; rv:153.0) Gecko/20100101 Firefox/153.0", "-HttpUserAgent", "+CanvasRandomization",
		`user_pref("network.proxy.socks_port", 11080);`, `user_pref("network.proxy.failover_direct", false);`, `socks_remote_dns", true`} {
		if !strings.Contains(js, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(js, "Liberation") || strings.Contains(js, "Linux") {
		t.Error("names Linux")
	}
	js, err = UserJS(Options{Persona: native()})
	if err != nil || strings.Contains(js, "useragent") || strings.Contains(js, "proxy.type") {
		t.Errorf("the native persona pretends something: %v\n%s", err, js)
	}
	for _, p := range []string{"ios", "android", "amiga", ""} {
		if _, err := UserJS(Options{Persona: p, Version: "153"}); err == nil {
			t.Errorf("%q accepted", p)
		}
	}
	if _, err := UserJS(Options{Persona: other}); err == nil {
		t.Error("no version accepted")
	}
	js, _ = UserJS(Options{Persona: other, Version: "153", Proxy: `x:1);evil(`})
	if strings.Contains(js, "evil") {
		t.Error("the proxy can add settings")
	}
}

func TestFontsAlwaysLeaveText(t *testing.T) {
	has := func(installed []string, f string) bool {
		return strings.Contains(strings.Join(allowed(looks["windows"].fonts, installed), ","), f)
	}
	if has([]string{"Arial", "Liberation Sans"}, "Liberation") {
		t.Error("gives Linux away without need")
	}
	if !has([]string{"Liberation Sans"}, "Liberation Sans") || !has(nil, "DejaVu Sans") {
		t.Error("no font left")
	}
}
