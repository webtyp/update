package tests

import (
	"os/exec"
	"strings"
	"testing"

	"webtyp.com/update"
)

func TestInstallScriptShWithInstallPath(t *testing.T) {
	s := update.InstallScriptSh(update.BootstrapScript{
		Repo:        "webtyp/selfupdate",
		Command:     "selfupdate",
		InstallPath: "/usr/local/bin/selfupdate",
	})
	for _, want := range []string{
		"https://github.com/webtyp/selfupdate/releases/latest",
		`install -o root -g root -m 0755 "$WORK/$BIN" "/usr/local/bin/selfupdate"`,
		`"/usr/local/bin/selfupdate" "$@"`,
		update.ReleaseOf("webtyp/selfupdate").Identity("$TAG"),
	} {
		if !strings.Contains(s, want) {
			t.Errorf("script missing %q", want)
		}
	}
	if _, err := exec.LookPath("bash"); err == nil {
		cmd := exec.Command("bash", "-n")
		cmd.Stdin = strings.NewReader(s)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("generated script failed bash -n: %v\n%s", err, out)
		}
	}
}
