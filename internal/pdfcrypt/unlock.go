package pdfcrypt

import (
	"fmt"
	"unicode/utf8"

	"breadbuns/internal/pdf"
)

// Unlock authenticates password (user or owner) against an /Encrypt
// dictionary of any Standard security handler revision breadbuns reads —
// V1/R2 and V2/R3 (RC4), V4/R4 (RC4 or AES-128 crypt filters) and V5/R5-R6
// (AES-256) — and returns a pdf.Transform that decrypts the document's
// strings and streams. trailerID is the first element of the trailer's
// /ID array (the legacy key derivation depends on it). warning is non-empty
// when the file decrypts but an integrity check (the V5 /Perms block)
// failed.
func Unlock(encDict pdf.Dict, trailerID []byte, password string) (fn pdf.Transform, warning string, err error) {
	if f, _ := encDict["Filter"].(pdf.Name); f != "Standard" {
		return nil, "", fmt.Errorf("unsupported security handler %q: breadbuns only handles password (Standard) encryption", string(f))
	}
	v, _ := asInt(encDict["V"])
	if v == 5 {
		key, err := Authenticate(encDict, password)
		if err != nil {
			return nil, "", err
		}
		if perr := VerifyPerms(encDict, key); perr != nil {
			warning = perr.Error()
		}
		cf, _ := encDict["CF"].(pdf.Dict)
		stm, _, err := cryptFilter(cf, encDict["StmF"])
		if err != nil {
			return nil, "", err
		}
		str, _, err := cryptFilter(cf, encDict["StrF"])
		if err != nil {
			return nil, "", err
		}
		return transformFor(key, str, stm), warning, nil
	}

	lp, err := parseLegacy(encDict, trailerID)
	if err != nil {
		return nil, "", err
	}
	for _, pw := range passwordCandidates(password) {
		if key, ok := lp.checkUser(pw); ok {
			return transformFor(key, lp.strMethod, lp.stmMethod), "", nil
		}
		if key, ok := lp.checkOwner(pw); ok {
			return transformFor(key, lp.strMethod, lp.stmMethod), "", nil
		}
	}
	return nil, "", ErrIncorrectPassword
}

// passwordCandidates returns the byte forms to try for a legacy (R2-R4)
// password. Those revisions expect PDFDocEncoding, not UTF-8; for ASCII the
// two agree, and for other text the Latin-1 form matches what most writers
// produced.
func passwordCandidates(password string) [][]byte {
	utf := []byte(password)
	if len(utf) > 32 {
		utf = utf[:32]
	}
	out := [][]byte{utf}
	if utf8.ValidString(password) && len(password) != utf8.RuneCountInString(password) {
		var latin []byte
		for _, r := range password {
			if r > 0xFF {
				return out
			}
			latin = append(latin, byte(r))
		}
		if len(latin) > 32 {
			latin = latin[:32]
		}
		out = append(out, latin)
	}
	return out
}

func transformFor(fileKey []byte, str, stm cryptMethod) pdf.Transform {
	return func(ref pdf.Ref, stream bool, data []byte) ([]byte, error) {
		m := str
		if stream {
			m = stm
		}
		switch m {
		case methodRC4:
			return rc4Crypt(objectKey(fileKey, ref, false), data), nil
		case methodAESV2:
			return aesCBCDecrypt(objectKey(fileKey, ref, true), data)
		case methodAESV3:
			return aesCBCDecrypt(fileKey, data)
		default:
			return data, nil
		}
	}
}
