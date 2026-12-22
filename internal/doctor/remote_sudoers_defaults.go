package doctor

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// sudoersDefaultsGrade says which values of one Defaults option doctor
// passes. The grade is an allowlist: an option sudoersSafeDefaults does not
// name, or a value its grade does not accept, fails, so an option sudo adds
// later, or a value doctor cannot read, is a gap until doctor knows it.
type sudoersDefaultsGrade int

const (
	// defaultsEitherState is a flag that neither state lets a sudo user run
	// more, run it with code or files the user chooses, or skip
	// authentication: logging, mail, prompts, and terminal handling.
	defaultsEitherState sudoersDefaultsGrade = iota
	// defaultsOnlyOn and defaultsOnlyOff are flags that are safe in one
	// state only, such as env_reset on or setenv off.
	defaultsOnlyOn
	defaultsOnlyOff
	// defaultsNumber is a count or a timeout, or the option turned off.
	defaultsNumber
	// defaultsWord is a syslog facility or priority name, or off.
	defaultsWord
	// defaultsText is a message sudo prints to the caller.
	defaultsText
	// defaultsTuple is one of the words sudoersDefaultsTuples lists, or a
	// flag.
	defaultsTuple
	// defaultsDirectoryList, defaultsDirectory, and defaultsFile name paths
	// sudo searches, reads, or writes as root. Each one must resolve to a
	// path only root can change, by the host's verdict; logfile may also be
	// off.
	defaultsDirectoryList
	defaultsDirectory
	defaultsFile
	// defaultsEnvNames is env_keep or env_check: every name it adds must be
	// one sudoersKeptEnvNames covers.
	defaultsEnvNames
	// defaultsAnyList is env_delete, which only takes names away, and env_reset
	// on already drops them.
	defaultsAnyList
)

// sudoersSafeDefaults is every Defaults option doctor passes, with the
// values it may hold (see sudoersDefaultsGrade).
var sudoersSafeDefaults = map[string]sudoersDefaultsGrade{
	"use_pty": defaultsEitherState, "requiretty": defaultsEitherState,
	"mail_always": defaultsEitherState, "mail_badpass": defaultsEitherState,
	"mail_no_user": defaultsEitherState, "mail_no_host": defaultsEitherState,
	"mail_no_perms": defaultsEitherState, "mail_all_cmnds": defaultsEitherState,
	"log_host": defaultsEitherState, "log_year": defaultsEitherState,
	"log_input": defaultsEitherState, "log_output": defaultsEitherState,
	"log_stdin": defaultsEitherState, "log_stdout": defaultsEitherState,
	"log_stderr": defaultsEitherState, "log_ttyin": defaultsEitherState,
	"log_ttyout": defaultsEitherState, "compress_io": defaultsEitherState,
	"iolog_flush": defaultsEitherState, "log_allowed": defaultsEitherState,
	"log_denied": defaultsEitherState, "log_subcmds": defaultsEitherState,
	"log_exit_status": defaultsEitherState, "syslog_pid": defaultsEitherState,
	"ignore_audit_errors": defaultsEitherState, "ignore_iolog_errors": defaultsEitherState,
	"ignore_logfile_errors": defaultsEitherState, "insults": defaultsEitherState,
	"pwfeedback": defaultsEitherState, "passprompt_override": defaultsEitherState,
	"long_otp_prompt": defaultsEitherState, "path_info": defaultsEitherState,
	"set_utmp": defaultsEitherState, "utmp_runas": defaultsEitherState,
	"noexec": defaultsEitherState, "intercept": defaultsEitherState,
	"intercept_verify": defaultsEitherState, "intercept_authenticate": defaultsEitherState,
	"set_logname": defaultsEitherState, "set_home": defaultsEitherState,
	"always_set_home": defaultsEitherState, "fqdn": defaultsEitherState,
	"root_sudo": defaultsEitherState, "rootpw": defaultsEitherState,
	"pam_session": defaultsEitherState, "pam_setcred": defaultsEitherState,
	"match_group_by_gid": defaultsEitherState,
	// Off, each lets a caller pass the caller's environment, skip password
	// checks, reuse terminal credentials, or edit through controlled links.
	"env_reset": defaultsOnlyOn, "authenticate": defaultsOnlyOn,
	"ignore_dot": defaultsOnlyOn, "tty_tickets": defaultsOnlyOn,
	"sudoedit_checkdir": defaultsOnlyOn, "pam_acct_mgmt": defaultsOnlyOn,
	// On, each widens caller control over execution environment or policy.
	"setenv": defaultsOnlyOff, "stay_setuid": defaultsOnlyOff,
	"closefrom_override": defaultsOnlyOff, "umask_override": defaultsOnlyOff,
	"visiblepw": defaultsOnlyOff, "targetpw": defaultsOnlyOff,
	"runaspw": defaultsOnlyOff, "preserve_groups": defaultsOnlyOff,
	"sudoedit_follow": defaultsOnlyOff, "intercept_allow_setid": defaultsOnlyOff,
	"log_passwords": defaultsOnlyOff, "runas_allow_unknown_id": defaultsOnlyOff,
	"case_insensitive_user": defaultsOnlyOff, "case_insensitive_group": defaultsOnlyOff,
	"ignore_local_sudoers": defaultsOnlyOff, "shell_noargs": defaultsOnlyOff,
	"passwd_tries": defaultsNumber, "passwd_timeout": defaultsNumber,
	"timestamp_timeout": defaultsNumber, "loglinelen": defaultsNumber,
	"syslog_maxlen": defaultsNumber, "command_timeout": defaultsNumber,
	"syslog": defaultsWord, "syslog_goodpri": defaultsWord, "syslog_badpri": defaultsWord,
	"badpass_message": defaultsText, "passprompt": defaultsText, "authfail_message": defaultsText,
	"lecture": defaultsTuple, "listpw": defaultsTuple, "verifypw": defaultsTuple,
	"timestamp_type":  defaultsTuple,
	sudoersSecurePath: defaultsDirectoryList, "iolog_dir": defaultsDirectory,
	"logfile":  defaultsFile,
	"env_keep": defaultsEnvNames, "env_check": defaultsEnvNames,
	"env_delete": defaultsAnyList,
}

var sudoersDefaultsTuples = map[string][]string{
	"lecture":        {"never", "once", "always"},
	"listpw":         {"all", "always", "any", "never"},
	"verifypw":       {"all", "always", "any", "never"},
	"timestamp_type": {"tty", "ppid", "kernel"},
}

var sudoersTupleFlags = []string{"lecture", "listpw", "verifypw"}

var sudoersDefaultsReasons = map[string]string{
	"setenv":          "lets a sudo user set LD_PRELOAD for a root command",
	"env_reset":       "keeps the caller's environment for a root command",
	"authenticate":    "lets every rule run without a password",
	sudoersSecurePath: "lets a root command search the caller's PATH",
}

var sudoersPathOptions = func() []string {
	var names []string
	for name, grade := range sudoersSafeDefaults {
		if grade == defaultsDirectoryList || grade == defaultsDirectory || grade == defaultsFile {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}()

var sudoersKeptEnvNames = []string{
	"COLORS", "DISPLAY", "HOSTNAME", "KRB5CCNAME", "LS_COLORS", "PS1", "PS2",
	"XAUTHORITY", "XAUTHORIZATION", "XDG_CURRENT_DESKTOP",
	"COLORTERM", "LANG", "LANGUAGE", "LC_*", "LINGUAS", "TERM", "TZ",
}

var (
	sudoersNumberPattern = regexp.MustCompile(`^([0-9]+([.][0-9]+)?|([0-9]+[dhmsDHMS])+)$`)
	sudoersWordPattern   = regexp.MustCompile(`^[a-z0-9]+$`)
)

// sudoersDefaults is one Defaults line parsed from cvtsudoers JSON output.
type sudoersDefaults struct {
	Binding []sudoersMember  `json:"Binding"`
	Options []map[string]any `json:"Options"`
}

// defaultsFindings grades every Defaults option against sudoersSafeDefaults.
func (p sudoersPolicy) defaultsFindings(paths map[string]string) []string {
	var findings []string
	securePath := false
	for _, defaults := range p.Defaults {
		subject := formatDefaultsSubject(defaults.Binding)
		for _, option := range defaults.Options {
			if _, named := option[sudoersSecurePath]; named && len(defaults.Binding) == 0 {
				securePath = true
			}
			for _, gap := range defaultsOptionGaps(option, paths) {
				findings = append(findings, driftFailPrefix+sudoersFindingSubject+" "+subject+" "+gap)
			}
		}
	}
	if !securePath {
		findings = append(findings, driftFailPrefix+sudoersFindingSubject+" Defaults sets no "+sudoersSecurePath+", so a root command searches the caller's PATH")
	}
	return findings
}

func formatDefaultsSubject(binding []sudoersMember) string {
	if len(binding) == 0 {
		return "Defaults"
	}
	names := make([]string, len(binding))
	for i, member := range binding {
		names[i] = member.String()
		if member.negated() {
			names[i] = "!" + names[i]
		}
	}
	return "Defaults for " + strings.Join(names, ", ")
}

func defaultsOptionGaps(option map[string]any, paths map[string]string) []string {
	operation, changesList := option[sudoersListOperation]
	if changesList && operation != sudoersListOperationAdd && operation != sudoersListOperationAssign && operation != sudoersListOperationRemove {
		return []string{fmt.Sprintf("changes a list with operation %v, which doctor cannot read", operation)}
	}
	var gaps []string
	for name, value := range option {
		if name != sudoersListOperation {
			gaps = append(gaps, defaultsValueGaps(name, value, operation == sudoersListOperationRemove, paths)...)
		}
	}
	return gaps
}

// defaultsValueGaps grades one option's value by its sudoersSafeDefaults grade.
func defaultsValueGaps(name string, value any, removes bool, paths map[string]string) []string {
	grade, known := sudoersSafeDefaults[name]
	if known {
		if defaultsScalarAccepted(name, grade, value, removes) {
			return nil
		}
		if gaps, handled := defaultsStructuredValueGaps(name, grade, value, paths); handled {
			return gaps
		}
	}
	_, isFlag := value.(bool)
	reason, specific := sudoersDefaultsReasons[name]
	if !specific || !isFlag {
		reason = "doctor does not grade as safe"
	}
	return []string{describeDefaultsValue(name, value) + ", which " + reason}
}

var scalarGradeValidators = map[sudoersDefaultsGrade]func(name, text string, flag, isFlag, isText, removes bool) bool{
	defaultsEitherState: func(_, _ string, _, isFlag, _, _ bool) bool { return isFlag },
	defaultsOnlyOn:      func(_, _ string, flag, isFlag, _, _ bool) bool { return isFlag && flag },
	defaultsOnlyOff:     func(_, _ string, flag, isFlag, _, _ bool) bool { return isFlag && !flag },
	defaultsNumber: func(_, text string, flag, isFlag, isText, _ bool) bool {
		return (isFlag && !flag) || (isText && sudoersNumberPattern.MatchString(text))
	},
	defaultsWord: func(_, text string, flag, isFlag, isText, _ bool) bool {
		return (isFlag && !flag) || (isText && sudoersWordPattern.MatchString(text))
	},
	defaultsText: func(_, _ string, _, _, isText, _ bool) bool { return isText },
	defaultsTuple: func(name, text string, _, isFlag, isText, _ bool) bool {
		return (isFlag && slices.Contains(sudoersTupleFlags, name)) || (isText && slices.Contains(sudoersDefaultsTuples[name], text))
	},
	defaultsEnvNames:  func(_, _ string, flag, isFlag, _, removes bool) bool { return (isFlag && !flag) || removes },
	defaultsDirectory: func(_, _ string, flag, isFlag, _, _ bool) bool { return isFlag && !flag },
	defaultsFile:      func(_, _ string, flag, isFlag, _, _ bool) bool { return isFlag && !flag },
}

func defaultsScalarAccepted(name string, grade sudoersDefaultsGrade, value any, removes bool) bool {
	if grade == defaultsAnyList {
		_, isFlag := value.(bool)
		return isFlag || stringList(value)
	}
	validator, ok := scalarGradeValidators[grade]
	if !ok {
		return false
	}
	flag, isFlag := value.(bool)
	text, isText := value.(string)
	return validator(name, text, flag, isFlag, isText, removes)
}

func defaultsStructuredValueGaps(name string, grade sudoersDefaultsGrade, value any, paths map[string]string) ([]string, bool) {
	text, isText := value.(string)
	switch {
	case grade == defaultsDirectoryList && isText && text != "":
		var gaps []string
		for _, directory := range strings.Split(text, sudoersSecurePathSeparator) {
			gaps = append(gaps, defaultsPathGaps(name, sudoersPathDirectory, directory, paths)...)
		}
		return gaps, true
	case grade == defaultsDirectory && isText:
		return defaultsPathGaps(name, sudoersPathDirectory, text, paths), true
	case grade == defaultsFile && isText:
		return defaultsPathGaps(name, sudoersPathFile, text, paths), true
	case grade == defaultsEnvNames && stringList(value):
		var gaps []string
		for _, entry := range value.([]any) {
			if !keptEnvName(entry.(string)) {
				gaps = append(gaps, fmt.Sprintf("adds %q to %s, which keeps it in the environment of a root command", entry, name))
			}
		}
		return gaps, true
	default:
		return nil, false
	}
}

func describeDefaultsValue(name string, value any) string {
	switch value := value.(type) {
	case bool:
		if value {
			return "turns on " + name
		}
		return "turns off " + name
	case string:
		return fmt.Sprintf("sets %s to %q", name, value)
	default:
		return fmt.Sprintf("sets %s in a form doctor cannot read", name)
	}
}

func stringList(value any) bool {
	entries, ok := value.([]any)
	if !ok {
		return false
	}
	for _, entry := range entries {
		if _, ok := entry.(string); !ok {
			return false
		}
	}
	return true
}

func keptEnvName(entry string) bool {
	name, _, _ := strings.Cut(entry, "=")
	prefix, wildcard := strings.CutSuffix(name, sudoersEnvWildcard)
	for _, kept := range sudoersKeptEnvNames {
		keptPrefix, keptWildcard := strings.CutSuffix(kept, sudoersEnvWildcard)
		if keptWildcard && strings.HasPrefix(prefix, keptPrefix) || !wildcard && !keptWildcard && name == kept {
			return true
		}
	}
	return false
}

func defaultsPathGaps(name, kind, path string, paths map[string]string) []string {
	subject := fmt.Sprintf("names %q in %s, ", path, name)
	switch verdict, checked := paths[kind+sudoCommandVerdictSeparator+path]; {
	case !strings.HasPrefix(path, "/"):
		return []string{subject + "which is not an absolute path"}
	case strings.Contains(path, sudoersPathEscape):
		return []string{subject + "which holds a sudo escape doctor cannot check"}
	case !checked:
		return []string{subject + "which the host did not check"}
	case verdict != sudoCommandSafe:
		return []string{subject + verdict}
	}
	return nil
}
