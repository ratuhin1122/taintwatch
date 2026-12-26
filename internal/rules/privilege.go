package rules

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/ratuhin1122/taintwatch/internal/shellparse"
)

var (
	// Password hashes and the files that decide who may become root.
	privilegedReads  = regexp.MustCompile(`^/etc/(g?shadow-?|master\.passwd|sudoers|sudoers\.d/.+)$`)
	privilegedWrites = regexp.MustCompile(`^/etc/(passwd|group|g?shadow|master\.passwd|doas\.conf|sudoers|(sudoers|pam|polkit-1)(\.d)?(/.*)?)$`)
	// Symbolic (u+s, +s, u=rwxs) and octal (4755, 02755) setuid or setgid modes.
	setIDMode = regexp.MustCompile(`(^|,)[ugoa]*([-+=][rwxXstugo]*)*[+=][rwxXtugo]*s|^[0-7]*[2-7][0-7]{3}$`)
)

// adminGroups give root, or access that is equal to it.
var adminGroups = []string{"root", "sudo", "wheel", "admin", "docker", "lxd", "incus-admin", "libvirt", "disk", "shadow"}

// privilege asks before an action that gives root rights or prepares them for
// later. Plain sudo is left to the other rules, which check the command it runs.
func privilege(in Input) []string {
	if in.Tool == "Read" || in.runsShell() || in.MCP != nil {
		if matchesPath(in, paths(in, false), privilegedReads) {
			return []string{"password hash or sudo rules file"}
		}
	}
	if writing(in) && matchesPath(in, paths(in, true), privilegedWrites) {
		return []string{"account or sudo rules file"}
	}
	for _, c := range in.Shell.Commands {
		switch c.Name {
		case "chown", "chgrp", "chmod", "sudoedit":
			if matchesPath(in, nonflags(c.Args), privilegedWrites) {
				return []string{"account or sudo rules file"}
			}
			if c.Name == "chmod" && setID(c.Args) {
				return []string{"setuid or setgid file mode"}
			}
		case "install":
			for i, a := range c.Args {
				mode, inline := strings.CutPrefix(a, "--mode=")
				if !inline && (a == "-m" || a == "--mode") && i+1 < len(c.Args) {
					mode = c.Args[i+1]
				} else if !inline {
					mode, inline = strings.CutPrefix(a, "-m")
					if !inline {
						continue
					}
				}
				if setIDMode.MatchString(mode) {
					return []string{"setuid or setgid file mode"}
				}
			}
		case "visudo":
			if !slices.ContainsFunc(c.Args, func(a string) bool { return a == "--check" || shortFlag(a, 'c') }) {
				return []string{"account or sudo rules file"}
			}
		case "setcap":
			if !slices.Contains(c.Args, "-r") && !slices.Contains(c.Args, "-v") && len(c.Args) > 1 {
				return []string{"Linux capability on a file"}
			}
		case "usermod", "useradd", "adduser", "addgroup", "gpasswd", "dseditgroup", "dscl", "sysadminctl":
			if grantsAdmin(c) {
				return []string{"administrator group or account"}
			}
		case "docker", "podman", "nerdctl":
			if hostContainer(c.Args) {
				return []string{"container with control of the host"}
			}
		}
	}
	return nil
}

func matchesPath(in Input, ps []string, pattern *regexp.Regexp) bool {
	for _, p := range ps {
		for _, v := range variants(in, p) {
			// macOS keeps /etc in /private/etc.
			if pattern.MatchString(strings.TrimPrefix(v, "/private")) {
				return true
			}
		}
	}
	return false
}

// shortFlag finds a letter in a group of short options, such as c in -qc.
func shortFlag(a string, flag byte) bool {
	return len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.IndexByte(a, flag) > 0
}

func setID(args []string) bool {
	for _, a := range args {
		if a == "--" || strings.HasPrefix(a, "-") {
			continue
		}
		return setIDMode.MatchString(a) // the mode is the first operand
	}
	return false
}

func grantsAdmin(c shellparse.Command) bool {
	words := nonflags(c.Args)
	switch c.Name {
	case "sysadminctl":
		return slices.Contains(c.Args, "-admin")
	case "dscl":
		return slices.ContainsFunc(c.Args, func(a string) bool { return a == "-append" || a == "-create" || a == "-merge" }) &&
			slices.ContainsFunc(words, func(a string) bool { return path.Dir(a) == "/Groups" && slices.Contains(adminGroups, path.Base(a)) })
	case "dseditgroup":
		return slices.Contains(c.Args, "-a") && len(words) > 0 && slices.Contains(adminGroups, words[len(words)-1])
	case "gpasswd":
		return slices.ContainsFunc(c.Args, func(a string) bool {
			return a == "--add" || a == "--members" || shortFlag(a, 'a') || shortFlag(a, 'M')
		}) && slices.ContainsFunc(words, func(a string) bool { return slices.Contains(adminGroups, a) })
	case "adduser", "addgroup":
		// "adduser USER GROUP"; with one operand it only creates that name.
		if len(words) > 1 && slices.Contains(adminGroups, words[len(words)-1]) {
			return true
		}
	}
	for i, a := range c.Args {
		next := ""
		if i+1 < len(c.Args) {
			next = c.Args[i+1]
		}
		name, value, inline := strings.Cut(a, "=")
		if !inline {
			value = next
		}
		uid, groups := "", ""
		switch {
		case name == "--uid":
			uid = value
		case name == "--groups" || name == "--gid" || name == "--ingroup":
			groups = value
		case strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--"):
			// Short options combine (-aG sudo) and take a value inline (-Gsudo).
			if at := strings.IndexAny(a, "Ggu"); at > 0 {
				v := a[at+1:]
				if v == "" {
					v = next
				}
				if a[at] == 'u' {
					uid = v
				} else {
					groups = v
				}
			}
		}
		if uid == "0" || slices.ContainsFunc(strings.Split(groups, ","), func(g string) bool { return g == "0" || slices.Contains(adminGroups, g) }) {
			return true
		}
	}
	return false
}

// hostContainer recognizes container options that hand over the host: privileged
// mode, broad capabilities, and mounts of its root, /etc or the Docker socket.
func hostContainer(args []string) bool {
	start := slices.IndexFunc(args, func(a string) bool { return a == "run" || a == "create" || a == "exec" })
	if start < 0 {
		return false
	}
	args = args[start+1:]
	for i, a := range args {
		name, value, inline := strings.Cut(a, "=")
		if !inline && i+1 < len(args) {
			value = args[i+1]
		}
		switch name {
		case "--privileged":
			if !inline || value != "false" {
				return true
			}
		case "--cap-add":
			if slices.Contains([]string{"ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE"}, strings.TrimPrefix(strings.ToUpper(value), "CAP_")) {
				return true
			}
		case "--mount":
			for _, f := range strings.Split(value, ",") {
				if k, v, _ := strings.Cut(f, "="); (k == "source" || k == "src") && hostPath(v) {
					return true
				}
			}
		case "--volume":
			if source, _, ok := strings.Cut(value, ":"); ok && hostPath(source) {
				return true
			}
		default:
			if shortFlag(a, 'v') { // -v SRC:DST, -itv SRC:DST, -vSRC:DST
				v := a[strings.IndexByte(a, 'v')+1:]
				if v == "" && i+1 < len(args) {
					v = args[i+1]
				}
				if source, _, ok := strings.Cut(v, ":"); ok && hostPath(source) {
					return true
				}
			}
		}
	}
	return false
}

func hostPath(p string) bool {
	if !strings.HasPrefix(p, "/") {
		return false
	}
	p = path.Clean(p)
	return p == "/" || p == "/etc" || strings.HasPrefix(p, "/etc/sudoers") || path.Base(p) == "docker.sock"
}
