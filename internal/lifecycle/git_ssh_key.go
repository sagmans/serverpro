package lifecycle

import (
	"encoding/base64"
	"strings"
	"unicode"
)

const (
	// Managed SSH key filenames for newly provisioned hosts alongside the
	// legacy Ed25519 filenames kept on already-provisioned hosts.
	managedAccountKeyName       = "id_ecdsa"
	legacyManagedAccountKeyName = "id_ed25519"
	managedSigningKeyName       = "id_ecdsa_sign"
	legacyManagedSigningKeyName = "id_ed25519_sign"

	// Default ssh-keygen algorithm and bit size for newly generated managed
	// remote Git SSH keys.
	managedSSHKeyAlgorithm = "ecdsa"
	managedSSHKeyBits      = "384"

	// Accepted OpenSSH public key algorithm names returned by remote hosts.
	sshKeyTypeECDSA384       = "ecdsa-sha2-nistp384"
	sshKeyTypeRSA            = "ssh-rsa"
	sshKeyTypeEd25519        = "ssh-ed25519"
	sshKeyTypeMLDSA44Ed25519 = "ssh-mldsa44-ed25519"
)

// ManagedSigningKeyNames returns the managed signing key filenames in
// preference order (current default first, then legacy) so doctor repair and
// lifecycle setup share one canonical source of truth.
func ManagedSigningKeyNames() []string {
	return []string{managedSigningKeyName, legacyManagedSigningKeyName}
}

func isAllowedSSHPublicKeyType(keyType string) bool {
	switch keyType {
	case sshKeyTypeECDSA384, sshKeyTypeRSA, sshKeyTypeEd25519, sshKeyTypeMLDSA44Ed25519:
		return true
	default:
		return false
	}
}

// parseSSHPublicKey trims outer whitespace and validates that raw contains one
// single-line OpenSSH public key with an allowlisted algorithm and strict
// standard base64 key data. Rejecting extra lines and control characters keeps
// leaked private keys, multi-line shell output, and terminal escapes out of
// operator prompts.
func parseSSHPublicKey(raw string) (string, bool) {
	publicKey := strings.TrimSpace(raw)
	if publicKey == "" {
		return "", false
	}
	for _, r := range publicKey {
		if unicode.IsControl(r) {
			return "", false
		}
	}
	keyType, rest, ok := strings.Cut(publicKey, " ")
	if !ok || !isAllowedSSHPublicKeyType(keyType) {
		return "", false
	}
	keyData, _, _ := strings.Cut(rest, " ")
	if keyData == "" {
		return "", false
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(keyData)
	if err != nil || len(decoded) == 0 {
		return "", false
	}
	return publicKey, true
}
