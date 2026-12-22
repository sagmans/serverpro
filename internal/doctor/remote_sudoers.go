package doctor

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
)

const (
	// sudoersSectionMarker, sudoCommandsSectionMarker,
	// sudoersPathsSectionMarker, adminUIDSectionMarker, and
	// accountsSectionMarker split the privileged accounts probe output:
	// sudo's own reading of the rules, the host's verdict on each listed
	// command and on each path a Defaults option names, the admin's uid, and
	// the findings the host grades itself.
	sudoersSectionMarker      = "--- sudoers"
	sudoCommandsSectionMarker = "--- sudo commands"
	sudoersPathsSectionMarker = "--- sudoers paths"
	adminUIDSectionMarker     = "--- admin uid"
	accountsSectionMarker     = "--- accounts"
	// sudoersSourceFindingLead starts each finding for a sudo.conf or
	// nsswitch.conf setting that lets sudo read rules the parse above does
	// not hold, or load or run a swapped helper as root, so the operator
	// reads why every other grade may be short.
	sudoersSourceFindingLead = "sudo is set up beyond what doctor grades: "
	// sudoCommandVerdictSeparator splits a path from the host's verdict on
	// it, and a Defaults path's kind from the path. A path read out of the
	// JSON cannot hold a raw tab, because JSON escapes control characters.
	sudoCommandVerdictSeparator = "\t"
	// sudoersPathDirectory and sudoersPathFile are the kinds of path a
	// Defaults option names. The host checks that the path resolves to that
	// kind, and the words are also how its verdict spells the kind.
	sudoersPathDirectory = "directory"
	sudoersPathFile      = "file"
	// sudoersPathEscape starts a sudo escape (%{user}, %{seq}) that iolog_dir
	// expands per command, so the path the host would check is not the one
	// sudo writes.
	sudoersPathEscape = "%"
	// sudoersSecurePath is the option that replaces the caller's PATH for
	// every command, and sudoersSecurePathSeparator splits its directories
	// the way PATH splits.
	sudoersSecurePath          = "secure_path"
	sudoersSecurePathSeparator = ":"
	// sudoersListOperation is the JSON key that says how a list option
	// changes its list. sudoersListOperationAdd and sudoersListOperationAssign
	// are the "+=" and "=" forms, which can add names, and
	// sudoersListOperationRemove is the "-=" form, which can only take names
	// out.
	sudoersListOperation       = "operation"
	sudoersListOperationAdd    = "list_add"
	sudoersListOperationAssign = "list_assign"
	sudoersListOperationRemove = "list_remove"
	// sudoCommandSafe is the host's verdict on a path that only root can
	// change and that does not resolve to a root-equivalent command.
	sudoCommandSafe = "ok"
	// sudoersFindingSubject names where a rule comes from. sudo's parser
	// merges every included file and does not say which one held a rule.
	sudoersFindingSubject = "sudoers"
	// sudoersAllCommands is the command sudo reads as every command.
	sudoersAllCommands = "ALL"
	// sudoersEnvWildcard ends an env_keep or env_check entry that keeps every
	// name it starts.
	sudoersEnvWildcard = "*"
	// sudoersCommandWildcards are the characters that make a command path a
	// pattern; a pattern can match a file the account controls.
	sudoersCommandWildcards = "*?["
	// rootUID is the uid sudoers writes as "#0".
	rootUID = "0"
)

// sudoersExemptPrincipals are the principals the privileged accounts check
// does not grade as sudoers grants: root, and the sudo and admin groups,
// whose members the group scan reports one by one.
var sudoersExemptPrincipals = []string{"root", "%sudo", "%admin"}

type sudoersPolicy struct {
	Defaults  []sudoersDefaults  `json:"Defaults"`
	UserSpecs *[]sudoersUserSpec `json:"User_Specs"`
}

// commandNameExpressions are commandNamePatterns compiled once for the Go
// side of the root-equivalent check, so Go and the host's sed agree.
var commandNameExpressions = func() []*regexp.Regexp {
	expressions := make([]*regexp.Regexp, len(commandNamePatterns))
	for i, pattern := range commandNamePatterns {
		expressions[i] = regexp.MustCompile(pattern)
	}
	return expressions
}()

// sudoersUserSpec is one rule after alias expansion: who, on which hosts,
// and the command specs. Hosts are not graded, because a rule for another
// host name applies after one hostname change.
type sudoersUserSpec struct {
	Users     []sudoersMember   `json:"User_List"`
	CmndSpecs []sudoersCmndSpec `json:"Cmnd_Specs"`
}

// sudoersCmndSpec is one command list with its tags and options. The runas
// list is not graded: a rule that runs a command as another account still
// hands out that account's access, and doctor reviews every grant.
type sudoersCmndSpec struct {
	Options  []map[string]any `json:"Options"`
	Commands []sudoersMember  `json:"Commands"`
}

// sudoersMember is one entry of a user, host, binding, or command list: a
// single typed name (username, usergroup, userid, command, ...) plus an
// optional negation and command digest.
type sudoersMember map[string]any

// sudoersMemberSpellings map a JSON member type to the sudoers prefix that
// writes it, so findings show principals the way an operator wrote them.
// The order is fixed because a command member also carries digest keys.
var sudoersMemberSpellings = []struct{ kind, prefix string }{
	{"username", ""}, {"usergroup", "%"}, {"userid", "#"}, {"usergid", "%#"},
	{"netgroup", "+"}, {"nonunixgroup", "%:"}, {"nonunixgid", "%:#"},
	{"hostname", ""}, {"command", ""},
}

func (m sudoersMember) negated() bool {
	negated, _ := m["negated"].(bool)
	return negated
}

// String spells the member as sudoers would. A member type the list does
// not know keeps its JSON name, so a new type still shows in a finding and
// is graded like any other principal.
func (m sudoersMember) String() string {
	for _, spelling := range sudoersMemberSpellings {
		if value, ok := m[spelling.kind]; ok {
			return spelling.prefix + fmt.Sprint(value)
		}
	}
	kinds := make([]string, 0, len(m))
	for kind := range m {
		if kind != "negated" {
			kinds = append(kinds, kind)
		}
	}
	if len(kinds) == 0 {
		return "(empty)"
	}
	sort.Strings(kinds)
	return kinds[0] + "=" + fmt.Sprint(m[kinds[0]])
}

// command returns the command text, and false when the entry is not a
// command at all, which the grader treats as unlimited.
func (m sudoersMember) command() (string, bool) {
	command, ok := m["command"].(string)
	return command, ok
}

// gradePrivilegedAccounts returns the grader for privilegedAccountsCommand's
// output. sudo's own parser (cvtsudoers) reads the rules on the host, so
// includes, aliases, continued lines, negation, uid users, and user lists
// mean exactly what they mean to sudo; Go grades the parsed rules because
// the host has no JSON tool doctor can rely on. Any section it cannot read
// fails the check as a probe failure, never as a host with nothing to
// report.
func gradePrivilegedAccounts(admin string) func(string) (string, error) {
	return func(out string) (string, error) {
		sections, err := splitProbeSections(out, sudoersSectionMarker, sudoCommandsSectionMarker, sudoersPathsSectionMarker, adminUIDSectionMarker, accountsSectionMarker)
		if err != nil {
			return "", err
		}
		policy, err := parseSudoersPolicy(sections[sudoersSectionMarker])
		if err != nil {
			return "", err
		}
		verdicts, err := parseHostVerdicts(sections[sudoCommandsSectionMarker], 2, "sudo command")
		if err != nil {
			return "", err
		}
		paths, err := parseHostVerdicts(sections[sudoersPathsSectionMarker], 3, "sudoers path")
		if err != nil {
			return "", err
		}
		exempt := append(slices.Clone(sudoersExemptPrincipals), admin, "#"+rootUID)
		if uid := strings.TrimSpace(sections[adminUIDSectionMarker]); uid != "" {
			exempt = append(exempt, "#"+uid)
		}
		findings := append(policy.defaultsFindings(paths), policy.ruleFindings(exempt, verdicts)...)
		var details []string
		for _, line := range strings.Split(sections[accountsSectionMarker], "\n") {
			switch line = strings.TrimSpace(line); {
			case line == "":
			case strings.HasPrefix(line, driftFailPrefix), strings.HasPrefix(line, driftWarnPrefix):
				findings = append(findings, line)
			default:
				details = append(details, line)
			}
		}
		sort.Strings(findings)
		return strings.Join(append(slices.Compact(findings), details...), "\n"), nil
	}
}

// splitProbeSections cuts probe output at whole marker lines, which must
// all appear in order: a missing one means the probe stopped part way. No
// section body can hold a marker line, because JSON escapes newlines and a
// path line always carries a tab.
func splitProbeSections(out string, markers ...string) (map[string]string, error) {
	sections := make(map[string][]string, len(markers))
	current, next := "", 0
	for _, line := range strings.Split(out, "\n") {
		if next < len(markers) && line == markers[next] {
			current = markers[next]
			sections[current] = []string{}
			next++
			continue
		}
		if current != "" {
			sections[current] = append(sections[current], line)
		}
	}
	if next < len(markers) {
		return nil, fmt.Errorf("could not evaluate privileged accounts: probe output has no %q section", markers[next])
	}
	joined := make(map[string]string, len(markers))
	for marker, lines := range sections {
		joined[marker] = strings.Join(lines, "\n")
	}
	return joined, nil
}

// parseSudoersPolicy fails on anything but one JSON document with a
// User_Specs section, so a truncated or changed format never reads as a host
// whose sudoers grants nothing.
func parseSudoersPolicy(document string) (sudoersPolicy, error) {
	var policy sudoersPolicy
	decoder := json.NewDecoder(strings.NewReader(document))
	decoder.UseNumber()
	if err := decoder.Decode(&policy); err != nil {
		return policy, fmt.Errorf("could not evaluate privileged accounts: cannot read sudo's parse of the sudoers rules: %w", err)
	}
	if decoder.More() {
		return policy, errors.New("could not evaluate privileged accounts: sudo's parse of the sudoers rules holds more than one document")
	}
	if policy.UserSpecs == nil {
		return policy, errors.New("could not evaluate privileged accounts: sudo's parse of the sudoers rules has no User_Specs")
	}
	return policy, nil
}

// parseHostVerdicts reads the host's tab-separated verdict lines: fields-1
// key fields (a command path, or a Defaults path's kind and path) and the
// verdict, which may itself hold a tab from a file name the host found. The
// key joins the key fields with the same tab, so Go looks a path up the way
// the host printed it.
func parseHostVerdicts(section string, fields int, what string) (map[string]string, error) {
	verdicts := map[string]string{}
	for _, line := range strings.Split(section, "\n") {
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, sudoCommandVerdictSeparator, fields)
		if len(parts) < fields || slices.Contains(parts, "") {
			return nil, fmt.Errorf("could not evaluate privileged accounts: unreadable %s check %q", what, line)
		}
		verdicts[strings.Join(parts[:fields-1], sudoCommandVerdictSeparator)] = parts[fields-1]
	}
	return verdicts, nil
}

// sudoersSafeOptions are the per-command options that cannot widen what a rule grants.
var sudoersSafeOptions = []string{
	"authenticate", "noexec", "intercept", "send_mail", "log_input",
	"log_output", "sudoedit_follow", "runcwd", "notbefore", "notafter",
	"command_timeout",
}

// ruleFindings grades every command spec for every principal that is not exempt.
func (p sudoersPolicy) ruleFindings(exempt []string, verdicts map[string]string) []string {
	var findings []string
	for _, spec := range *p.UserSpecs {
		var principals []string
		for _, user := range spec.Users {
			if name := user.String(); !user.negated() && !slices.Contains(exempt, name) {
				principals = append(principals, name)
			}
		}
		if len(principals) == 0 {
			continue
		}
		for _, cmndSpec := range spec.CmndSpecs {
			for _, gap := range cmndSpec.gaps(verdicts) {
				for _, principal := range principals {
					findings = append(findings, gap.prefix+sudoersFindingSubject+" grants sudo to "+principal+gap.text)
				}
			}
		}
	}
	return findings
}

// sudoersGap is one graded reason, with the severity prefix it reports at.
type sudoersGap struct {
	prefix, text string
}

// gaps grades one command spec. A rule limited to absolute paths that only
// root can change is how a CI deploy user gets the few commands it needs,
// so it warns and names them; anything that may run every command, a
// root-equivalent command, a path that may hide one, or an option that can
// widen the grant fails.
func (s sudoersCmndSpec) gaps(verdicts map[string]string) []sudoersGap {
	listed, unlimited := s.collectCommandPaths()
	if unlimited {
		return []sudoersGap{{driftFailPrefix, " without a command limit"}}
	}
	var gaps []sudoersGap
	var rooted []string
	for _, path := range listed {
		if rootEquivalentName(path) {
			rooted = append(rooted, path)
		}
	}
	if len(rooted) > 0 {
		gaps = append(gaps, sudoersGap{driftFailPrefix, " for root-equivalent commands: " + strings.Join(rooted, " ")})
	}
	gaps = append(gaps, s.optionGaps()...)
	gaps = append(gaps, commandPathVerdictGaps(listed, rooted, verdicts)...)
	if len(gaps) == 0 && len(listed) > 0 {
		gaps = append(gaps, sudoersGap{driftWarnPrefix, sudoersListedSeparator + strings.Join(listed, " ")})
	}
	return gaps
}

func (s sudoersCmndSpec) collectCommandPaths() ([]string, bool) {
	var listed []string
	for _, entry := range s.Commands {
		command, ok := entry.command()
		if !ok {
			return nil, true
		}
		if entry.negated() {
			continue
		}
		path, _, _ := strings.Cut(command, " ")
		if command == sudoersAllCommands || !strings.HasPrefix(path, "/") || strings.HasSuffix(path, "/") || strings.ContainsAny(path, sudoersCommandWildcards) {
			return nil, true
		}
		if !slices.Contains(listed, path) {
			listed = append(listed, path)
		}
	}
	return listed, false
}

func commandPathVerdictGaps(listed, rooted []string, verdicts map[string]string) []sudoersGap {
	var gaps []sudoersGap
	for _, path := range listed {
		// A listed root-equivalent name already fails above; its host
		// verdict would only repeat the same finding.
		if slices.Contains(rooted, path) {
			continue
		}
		switch verdict, checked := verdicts[path]; {
		case strings.Contains(path, `\`):
			gaps = append(gaps, sudoersGap{driftFailPrefix, " for " + path + ", whose path holds a backslash that sudo and doctor may read differently"})
		case !checked:
			gaps = append(gaps, sudoersGap{driftFailPrefix, " for " + path + ", which the host did not check"})
		case verdict != sudoCommandSafe:
			gaps = append(gaps, sudoersGap{driftFailPrefix, " for " + path + ", " + verdict})
		}
	}
	return gaps
}

// optionGaps fails SETENV and every option that sudoersSafeOptions does not
// list.
func (s sudoersCmndSpec) optionGaps() []sudoersGap {
	var gaps []sudoersGap
	for _, option := range s.Options {
		for name, value := range option {
			switch {
			case name == "setenv":
				if enabled, _ := value.(bool); enabled {
					gaps = append(gaps, sudoersGap{driftFailPrefix, " with SETENV, which lets it set LD_PRELOAD for a root command"})
				}
			case !slices.Contains(sudoersSafeOptions, name):
				gaps = append(gaps, sudoersGap{driftFailPrefix, fmt.Sprintf(" with option %s=%v, which doctor does not grade as safe", name, value)})
			}
		}
	}
	return gaps
}

// rootEquivalentName reports whether a listed path's base name, normalized
// the way the host normalizes a resolved path, is a root-equivalent command.
func rootEquivalentName(path string) bool {
	base := path[strings.LastIndex(path, "/")+1:]
	for _, expression := range commandNameExpressions {
		base = expression.ReplaceAllString(base, "")
	}
	if slices.Contains(rootEquivalentCommands, base) {
		return true
	}
	for _, prefix := range rootEquivalentPrefixes {
		if strings.HasPrefix(base, prefix) {
			return true
		}
	}
	return false
}
