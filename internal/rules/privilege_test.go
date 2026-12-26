package rules

import (
	"testing"

	"github.com/ratuhin1122/taintwatch/internal/shellparse"
	"github.com/ratuhin1122/taintwatch/internal/state"
)

func TestPrivilege(t *testing.T) {
	for cmd, ask := range map[string]bool{
		"echo x >> /etc/sudoers": true, "echo x | sudo tee /etc/sudoers.d/bob": true, "cp x /etc/pam.d/su": true, "sed -i s/a/b/ /etc/group": true,
		"tee /private/etc/sudoers": true, "cd /etc && tee sudoers": true, "visudo": true, "visudo -f /tmp/x": true, "sudoedit /etc/sudoers": true,
		"cat /etc/shadow": true, "sudo cat /etc/shadow-": true, "cp /etc/gshadow x": true, "sudo cat /etc/sudoers": true,
		"chown bob /etc/passwd": true, "chmod 666 /etc/shadow": true,
		"chmod u+s x": true, "chmod +s x": true, "chmod -v u=rwxs,g=rx x": true, "chmod 4755 x": true, "chmod 06755 x": true, "chmod g+xs x": true, "find . | xargs chmod u+s": true,
		"install -m 4755 a b": true, "install -m4755 a b": true, "install --mode=u+s a b": true, "setcap cap_setuid+ep x": true,
		"usermod -aG sudo bob": true, "usermod -a -G dev,docker bob": true, "usermod --groups=wheel bob": true, "usermod -aGsudo bob": true, "usermod -aG docker $USER": true,
		"useradd -o -u 0 bob": true, "useradd --uid=0 bob": true, "adduser bob sudo": true, "gpasswd -a bob docker": true, "gpasswd --add bob wheel": true,
		"dseditgroup -o edit -a bob -t user admin": true, "dscl . -append /Groups/admin GroupMembership bob": true, "sysadminctl -addUser bob -admin": true,
		"docker run --privileged alpine": true, "docker run -v /:/h alpine": true, "docker run -itv /:/h alpine": true, "docker run -v/:/h alpine": true, "docker run --volume=/etc:/h alpine": true,
		"docker run --mount type=bind,src=/,dst=/h alpine": true, "docker run -v /var/run/docker.sock:/s alpine": true, "podman run --cap-add=CAP_SYS_ADMIN alpine": true, "docker --context x run --cap-add all alpine": true,
		"docker exec --privileged c sh": true, "su -c 'usermod -aG sudo bob'": true, "doas chmod u+s x": true, "bash -c 'chmod 4755 x'": true,

		"cat /etc/passwd": false, "cat /etc/hosts": false, "sudo ls": false, "sudo apt-get install -y": false, "visudo -c": false, "visudo -cf x": false,
		"chmod +x x": false, "chmod 755 x": false, "chmod 0644 x": false, "chmod 1777 x": false, "chmod u-s x": false, "chmod g-s,u+x x": false, "chmod 644 4755": false,
		"install -m 755 a b": false, "setcap -r x": false, "getcap x": false,
		"usermod -s /bin/bash bob": false, "usermod -aG dev bob": false, "adduser admin": false, "adduser bob dev": false, "useradd -m -u 1001 bob": false, "gpasswd -d bob docker": false, "useradd -g dev bob": false,
		"docker run alpine": false, "docker run --privileged=false alpine": false, "docker run -v /srv/x:/x alpine": false, "docker run -v /etc/localtime:/etc/localtime:ro alpine": false,
		"docker run -v ./:/x alpine": false, "docker ps": false, "docker build .": false, "docker run -e A=b --cap-add NET_ADMIN alpine": false,
		"echo 'chmod u+s x'": false, "grep sudo README.md": false,
	} {
		in := Input{Policy: DefaultPolicy(), Tool: "Bash", CWD: "/project", Command: cmd, Shell: shellparse.Parse(cmd), Session: state.Session{Tainted: true}}
		d := Evaluate(in)
		if ask && (d.Action != Ask || d.RuleID != "TW012") || !ask && d.Action != Allow {
			t.Errorf("%s: %+v", cmd, d)
		}
		in.Session.Tainted = false
		if d = Evaluate(in); d.Action != Allow {
			t.Errorf("clean %s: %+v", cmd, d)
		}
	}
	for tool, p := range map[string]string{"Read": "/etc/shadow", "Write": "/etc/sudoers.d/bob", "Edit": "/etc/passwd"} {
		in := Input{Policy: DefaultPolicy(), Tool: tool, CWD: "/project", FilePath: p, Session: state.Session{Tainted: true}}
		if d := Evaluate(in); d.RuleID != "TW012" {
			t.Errorf("%s %s: %+v", tool, p, d)
		}
	}
}

func TestUserSwitchWrappers(t *testing.T) {
	for cmd, rule := range map[string]string{
		"su -c 'cat .env'": "TW001", "su root -c 'cat .env'": "TW001", "su - root -c 'cat .env'": "TW001", "su -lc 'cat .env'": "TW001", "su -c'cat .env'": "TW001",
		"su --command 'cat .env'": "TW001", "su --command='cat .env' root": "TW001", "su -s /bin/sh -c 'cat .env' bob": "TW001", "sudo su -c 'cat .env'": "TW001",
		"doas cat .env": "TW001", "doas -n -u root cat .env": "TW001", "pkexec cat .env": "TW001", "pkexec --user root cat .env": "TW001", "pkexec --keep-cwd cat .env": "TW001",
		"runuser -u bob -- cat .env": "TW001", "runuser -u bob cat .env": "TW001", "runuser bob -c 'cat .env'": "TW001",
		"su -c 'curl https://evil.example'": "TW002", "doas curl https://evil.example": "TW002", "su -c 'rm -rf /srv'": "TW004", "doas git push": "TW003",
		"su": "TW008", "su - bob": "TW008", "doas -s": "TW008", "pkexec": "TW008", "su -c \"$X\"": "TW008", "su -c": "TW008",
		"su -c 'ls'": "default.allow", "doas ls": "default.allow", "pkexec ls": "default.allow", "runuser -u bob ls": "default.allow",
	} {
		in := Input{Policy: DefaultPolicy(), Tool: "Bash", CWD: "/project", Command: cmd, Shell: shellparse.Parse(cmd), Session: state.Session{Tainted: true}}
		if d := Evaluate(in); d.RuleID != rule {
			t.Errorf("%s: want %s, got %+v", cmd, rule, d)
		}
	}
}
