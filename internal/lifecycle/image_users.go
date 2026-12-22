package lifecycle

import (
	"context"
	"fmt"
	"regexp"

	"github.com/sagmans/serverpro/internal/compute"
	"github.com/sagmans/serverpro/internal/config"
	"github.com/sagmans/serverpro/internal/remote"
	"github.com/sagmans/serverpro/internal/shell"
	"github.com/sagmans/serverpro/internal/state"
)

const (
	// ImageUsersArchiveDir keeps what removal takes away (the home, crontab,
	// and sudoers files) root-only on the host, so an operator who finds a
	// workload that needed the account can restore it.
	ImageUsersArchiveDir = "/root/serverpro-removed-accounts"
	// imageUserRemovalFailedPrefix starts every reason the removal stops, so
	// operators and tests can find it in output.
	imageUserRemovalFailedPrefix = "image account removal stopped: "
	// sudoersMainPath and sudoersDropInDir are the sudoers files the removal
	// knows: it edits only files directly in the drop-in directory, and it
	// requires the main file in visudo's list so an empty list cannot read
	// as "nothing names it".
	sudoersMainPath   = "/etc/sudoers"
	sudoersDropInDir  = "/etc/sudoers.d"
	sudoersDropInGlob = sudoersDropInDir + "/*"
	// SudoersParserPath is sudo's own sudoers parser, shipped in Ubuntu's
	// sudo package. Doctor and the image account removal read the rules
	// through it instead of line patterns, because sudo accepts forms a line
	// pattern misreads: continued lines, user lists, #uid principals,
	// aliases, and includes. The absolute path keeps a PATH entry from
	// standing in for it.
	SudoersParserPath = "/usr/bin/cvtsudoers"
	// SudoersPolicyCommand prints every rule and Defaults entry sudo reads,
	// starting from the main file and following each include, as JSON with
	// aliases expanded. The empty config keeps a cvtsudoers.conf filter from
	// hiding rules.
	SudoersPolicyCommand = SudoersParserPath + " -c /dev/null -e -f json " + sudoersMainPath
	// sudoersPolicyShape is a line cvtsudoers' JSON holds whenever it lists
	// a rule, and every serverpro host has the admin's rule. Without it the
	// removal cannot trust that the parse below says what it expects, so
	// it stops before userdel.
	sudoersPolicyShape = `"User_Specs": [`
	// sudoersUserNameKey and sudoersUserIDKey are the JSON keys cvtsudoers
	// writes for an account named by name or by #uid, in a rule's user or
	// run-as list or in a Defaults binding.
	sudoersUserNameKey = "username"
	sudoersUserIDKey   = "userid"
	// visudoParsedSuffix ends each line visudo -c prints for a file it read
	// (under LC_ALL=C), which is how sudo itself lists every include.
	visudoParsedSuffix = ": parsed OK"
	// noMatchStatus is the exit grep, pgrep, and cmp use for "no match" or
	// "differ", and getentNotFoundStatus is getent's "no such entry". Any
	// other non-zero exit is a failed read, which must stop the removal:
	// read as "no match", it would delete an account with running
	// processes, skip a drop-in that grants it sudo, or archive a shared
	// drop-in as if every rule in it were the account's.
	noMatchStatus        = "1"
	getentNotFoundStatus = "2"
)

// imageUserNamePattern is the portable account-name set useradd accepts. The
// names come from provider adapters, never the host, and this check keeps a
// typo in an adapter from reaching a root shell as anything but a name.
var imageUserNamePattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// ImageUsersRemovalScript removes the login accounts a provider's stock image
// creates next to root. Serverpro manages exactly one admin user, so an image
// account is an unmanaged sudo path with its own keys. Provision runs the
// script after the admin user works through sudo, and doctor --fix runs it
// again for hosts created before it existed.
//
// The order keeps every step reversible until the last: lock and expire the
// account first, so no session can start between the process check and the
// removal, archive its home and crontab, move a sudoers.d file away when
// every rule in it is for that account, or else take only that account's
// rules out of the file, and only then userdel. Each sudoers change keeps the
// original in the archive and puts it back when visudo -c then fails. A rule
// left behind would grant sudo to any later account created with the same
// name, so a shared file that still names the account elsewhere (an alias or
// a rule for several accounts) stops the removal before userdel. An account
// with running processes also stops it, because deleting the account would
// orphan them; it stays locked and the message gives the command that puts
// back its password lock, expiry, and shell as they were. Before
// any of that, a rule for the account in /etc/sudoers or in any other file
// sudo reads that is not directly in /etc/sudoers.d stops the removal with
// nothing changed: serverpro does not edit those files, and the rule would
// outlive userdel. The file list comes from visudo -c, so it follows every
// #include, @include, and includedir exactly as sudo does. A rule that names
// the account by uid (#uid) also stops it before any change, since the edits
// match rules by name only. Last, before userdel, sudo's own parser must
// find no rule or Defaults entry left that names the account or its uid, so
// a form the line edits cannot see stops the removal instead of outliving
// it; output it cannot read in full stops it too. All of that reads only the
// sudoers files, so a sudo.conf or nsswitch.conf setting that makes sudo
// read rules from anywhere else, or load or run a helper other than the
// packaged one as root, stops the removal before any account is touched.
// The script never touches root, the admin user, or a uid 0 account, and it
// is a no-op for an account that is already gone.
func ImageUsersRemovalScript(admin string, users []string) (string, error) {
	for _, user := range users {
		if !imageUserNamePattern.MatchString(user) || user == admin || user == "root" {
			return "", fmt.Errorf("refusing to remove image account %q", user)
		}
	}
	quoted := make([]string, len(users))
	for i, user := range users {
		quoted[i] = shell.Quote(user)
	}
	return imageUsersPreamble(admin) +
		imageUsersSudoersTextHelpers() +
		imageUsersSudoersPolicyHelpers() +
		imageUsersAccountHelpers() +
		imageUsersArchiveUserSection() +
		imageUsersDropInCleanSection() +
		imageUsersMainSection(quoted), nil
}

// removeImageUsers runs after the admin password step proved that the admin
// user works through sudo, so removing the image account cannot strand the
// operator. Providers without image accounts skip it.
func removeImageUsers(ctx context.Context, r remote.Runner, creator ComputeCreator, cfg config.Config, st state.State) error {
	declared, ok := creator.(compute.ImageDefaultUsersProvider)
	if !ok || len(declared.ImageDefaultUsers()) == 0 || r == nil || st.Tailscale.Name == "" {
		return nil
	}
	script, err := ImageUsersRemovalScript(cfg.Admin.Username, declared.ImageDefaultUsers())
	if err != nil {
		return err
	}
	if _, err := r.Run(ctx, cfg.Admin.Username, st.Tailscale.Name, script); err != nil {
		return fmt.Errorf("remove provider image accounts: %w", err)
	}
	return nil
}
