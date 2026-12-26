package pdfcrypt

import (
	"bytes"
	"testing"

	"breadbuns/internal/pdf"
)

func TestVerifyPerms(t *testing.T) {
	key, err := GenerateFileKey()
	if err != nil {
		t.Fatal(err)
	}
	d := BuildEncryptDict("pw", key)
	got, err := Authenticate(d, "pw")
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	if err := VerifyPerms(d, got); err != nil {
		t.Fatalf("well-formed dict failed VerifyPerms: %v", err)
	}

	// Flip one ciphertext byte: the marker no longer decrypts.
	tampered := pdf.Clone(d).(pdf.Dict)
	perms := tampered["Perms"].(pdf.String)
	perms.Bytes[15] ^= 0x01
	tampered["Perms"] = perms
	if err := VerifyPerms(tampered, got); err == nil {
		t.Fatalf("tampered /Perms block passed")
	}

	// Alter /P without re-sealing the block: permissions disagree.
	altered := pdf.Clone(d).(pdf.Dict)
	altered["P"] = int64(-1)
	if err := VerifyPerms(altered, got); err == nil {
		t.Fatalf("altered /P passed")
	}

	// Alter /EncryptMetadata without re-sealing: flag disagrees.
	meta := pdf.Clone(d).(pdf.Dict)
	meta["EncryptMetadata"] = false
	if err := VerifyPerms(meta, got); err == nil {
		t.Fatalf("altered /EncryptMetadata passed")
	}

	// Missing block.
	missing := pdf.Clone(d).(pdf.Dict)
	delete(missing, "Perms")
	if err := VerifyPerms(missing, got); err == nil {
		t.Fatalf("missing /Perms passed")
	}
}

func TestPasswordNormalization(t *testing.T) {
	for in, want := range map[string]string{
		"plain ASCII":    "plain ASCII",
		"cafe\u0301":     "caf\u00e9",
		"\ufb01sh":       "fish",
		"a\u00a0b\u00ad": "a b",
		"\u200d":         "\u200d", // would be empty
		"bad\xff":        "bad\xff",
	} {
		if got := normalizePassword(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}

	key, err := GenerateFileKey()
	if err != nil {
		t.Fatal(err)
	}
	// Either way of typing the same password opens a newly locked file.
	d := BuildEncryptDict("cafe\u0301", key)
	for _, pw := range []string{"cafe\u0301", "caf\u00e9"} {
		if got, err := Authenticate(d, pw); err != nil || !bytes.Equal(got, key) {
			t.Errorf("%q: %v", pw, err)
		}
	}
	if _, err := Authenticate(d, "cafe"); err != ErrIncorrectPassword {
		t.Errorf("wrong password: %v", err)
	}

	// A file locked with the raw characters, as older builds did, still opens.
	raw := []byte("cafe\u0301")
	salts := []byte("validsltkey-salt")
	d["U"] = pdf.String{Bytes: concat(hash2B(raw, salts[:8], nil), salts)}
	d["UE"] = pdf.String{Bytes: aesCBCNoPadEncrypt(hash2B(raw, salts[8:], nil), zeroIV(), key)}
	d["O"], d["OE"] = nil, nil
	if got, err := Authenticate(d, "cafe\u0301"); err != nil || !bytes.Equal(got, key) {
		t.Errorf("file locked without normalization: %v", err)
	}
}
