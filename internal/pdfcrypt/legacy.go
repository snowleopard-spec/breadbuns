package pdfcrypt

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rc4"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"

	"breadbuns/internal/pdf"
)

// This file implements decryption for the pre-AES-256 revisions of the
// Standard security handler (ISO 32000-1 §7.6.3, §7.6.4): V1/R2 (RC4
// 40-bit), V2/R3 (RC4 up to 128-bit) and V4/R4 (crypt filters, RC4 or
// AES-128). These are still produced by many invoicing and reporting tools
// (iText, older Acrobat "compatible with Acrobat 6 and earlier", etc.).
// breadbuns never writes them: lock always produces AES-256 (V5/R6).

// passwordPad is the 32-byte padding string from Algorithm 2 step (a).
var passwordPad = []byte{
	0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41,
	0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08,
	0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80,
	0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A,
}

// cryptMethod is how one class of data (strings or streams) is encrypted.
type cryptMethod int

const (
	methodIdentity cryptMethod = iota // stored in the clear
	methodRC4                         // CFM /V2, or any V1-V3 file
	methodAESV2                       // AES-128-CBC, per-object key
	methodAESV3                       // AES-256-CBC, file key used directly
)

// legacyParams holds the parsed fields of a V1-V4 /Encrypt dictionary.
type legacyParams struct {
	v, r            int
	keyLen          int // file key length in bytes
	o, u            []byte
	p               int32
	id0             []byte
	encryptMetadata bool
	strMethod       cryptMethod
	stmMethod       cryptMethod
}

func parseLegacy(encDict pdf.Dict, id0 []byte) (*legacyParams, error) {
	lp := &legacyParams{id0: id0, encryptMetadata: true}
	lp.v, _ = asInt(encDict["V"])
	lp.r, _ = asInt(encDict["R"])
	if f, _ := encDict["Filter"].(pdf.Name); f != "Standard" {
		return nil, fmt.Errorf("unsupported security handler %q: breadbuns only handles password (Standard) encryption", string(f))
	}
	if lp.r < 2 || lp.r > 4 {
		return nil, fmt.Errorf("unsupported encryption revision R=%d", lp.r)
	}
	if b, ok := encDict["EncryptMetadata"].(bool); ok {
		lp.encryptMetadata = b
	}
	pv, _ := asInt(encDict["P"])
	lp.p = int32(pv)
	lp.o = asBytes(encDict["O"])
	lp.u = asBytes(encDict["U"])
	if len(lp.o) < 32 || len(lp.u) < 32 {
		return nil, errors.New("malformed /O or /U in encryption dictionary")
	}
	lp.o, lp.u = lp.o[:32], lp.u[:32]

	switch lp.v {
	case 1:
		lp.keyLen = 5
		lp.strMethod, lp.stmMethod = methodRC4, methodRC4
	case 2, 3:
		lp.keyLen = lengthBits(encDict["Length"], 40) / 8
		lp.strMethod, lp.stmMethod = methodRC4, methodRC4
	case 4:
		cf, _ := encDict["CF"].(pdf.Dict)
		var keyLen int
		var err error
		if lp.stmMethod, keyLen, err = cryptFilter(cf, encDict["StmF"]); err != nil {
			return nil, err
		}
		strKeyLen := 0
		if lp.strMethod, strKeyLen, err = cryptFilter(cf, encDict["StrF"]); err != nil {
			return nil, err
		}
		if keyLen == 0 {
			keyLen = strKeyLen
		}
		if keyLen == 0 {
			keyLen = lengthBits(encDict["Length"], 128) / 8
		}
		lp.keyLen = keyLen
	default:
		return nil, fmt.Errorf("unsupported encryption version V=%d", lp.v)
	}
	if lp.keyLen < 5 || lp.keyLen > 16 {
		return nil, fmt.Errorf("unsupported key length %d bits", lp.keyLen*8)
	}
	if lp.r == 2 {
		lp.keyLen = 5 // R2 is always 40-bit regardless of /Length
	}
	return lp, nil
}

// lengthBits reads a /Length key length in bits, falling back to def.
func lengthBits(v interface{}, def int) int {
	n, ok := asInt(v)
	if !ok || n <= 0 {
		return def
	}
	return n
}

// cryptFilter resolves a V4 /StmF or /StrF name through the /CF dictionary.
// It returns the method and the filter's key length in bytes (0 if the
// filter does not say).
func cryptFilter(cf pdf.Dict, nameVal interface{}) (cryptMethod, int, error) {
	name, _ := nameVal.(pdf.Name)
	if name == "" || name == "Identity" {
		return methodIdentity, 0, nil
	}
	fd, ok := cf[name].(pdf.Dict)
	if !ok {
		return 0, 0, fmt.Errorf("crypt filter /%s not defined in /CF", string(name))
	}
	// /Length in a crypt filter is specified in bytes, but some writers put
	// bits there; anything above 16 is taken to be bits.
	l, _ := asInt(fd["Length"])
	if l > 16 {
		l /= 8
	}
	switch m, _ := fd["CFM"].(pdf.Name); m {
	case "", "None":
		return methodIdentity, 0, nil
	case "V2":
		return methodRC4, l, nil
	case "AESV2":
		return methodAESV2, 16, nil
	case "AESV3":
		return methodAESV3, 32, nil
	default:
		return 0, 0, fmt.Errorf("unsupported crypt filter method /%s", string(m))
	}
}

func padPassword(pw []byte) []byte {
	out := make([]byte, 32)
	n := copy(out, pw)
	copy(out[n:], passwordPad)
	return out
}

// fileKey is Algorithm 2: derive the file encryption key from a (user)
// password.
func (lp *legacyParams) fileKey(pw []byte) []byte {
	h := md5.New()
	h.Write(padPassword(pw))
	h.Write(lp.o)
	var p [4]byte
	binary.LittleEndian.PutUint32(p[:], uint32(lp.p))
	h.Write(p[:])
	h.Write(lp.id0)
	if lp.r >= 4 && !lp.encryptMetadata {
		h.Write([]byte{0xFF, 0xFF, 0xFF, 0xFF})
	}
	sum := h.Sum(nil)
	if lp.r >= 3 {
		for i := 0; i < 50; i++ {
			s := md5.Sum(sum[:lp.keyLen])
			sum = s[:]
		}
	}
	return sum[:lp.keyLen]
}

// computeU is Algorithm 4 (R2) / Algorithm 5 (R3+): the /U value the given
// file key produces. For R3+ only the first 16 bytes are significant.
func (lp *legacyParams) computeU(key []byte) []byte {
	if lp.r == 2 {
		return rc4Crypt(key, passwordPad)
	}
	h := md5.New()
	h.Write(passwordPad)
	h.Write(lp.id0)
	out := rc4Crypt(key, h.Sum(nil))
	for i := 1; i <= 19; i++ {
		out = rc4Crypt(xorKey(key, byte(i)), out)
	}
	return out
}

// checkUser is Algorithm 6: if pw is the user password, return the file key.
func (lp *legacyParams) checkUser(pw []byte) ([]byte, bool) {
	key := lp.fileKey(pw)
	got := lp.computeU(key)
	n := 32
	if lp.r >= 3 {
		n = 16
	}
	if subtle.ConstantTimeCompare(got[:n], lp.u[:n]) == 1 {
		return key, true
	}
	return nil, false
}

// checkOwner is Algorithm 7: recover the user password from /O using the
// candidate owner password, then authenticate that as the user password.
func (lp *legacyParams) checkOwner(pw []byte) ([]byte, bool) {
	sum := md5.Sum(padPassword(pw))
	h := sum[:]
	if lp.r >= 3 {
		for i := 0; i < 50; i++ {
			s := md5.Sum(h)
			h = s[:]
		}
	}
	rk := h[:lp.keyLen]
	userPw := append([]byte(nil), lp.o...)
	if lp.r == 2 {
		userPw = rc4Crypt(rk, userPw)
	} else {
		for i := 19; i >= 0; i-- {
			userPw = rc4Crypt(xorKey(rk, byte(i)), userPw)
		}
	}
	// userPw is now the already-padded 32-byte user password; padding it
	// again in Algorithm 2 leaves it unchanged.
	return lp.checkUser(userPw)
}

// objectKey is Algorithm 1: the per-object key for RC4 or AESV2.
func objectKey(fileKey []byte, ref pdf.Ref, aesV2 bool) []byte {
	h := md5.New()
	h.Write(fileKey)
	h.Write([]byte{byte(ref.Num), byte(ref.Num >> 8), byte(ref.Num >> 16), byte(ref.Gen), byte(ref.Gen >> 8)})
	if aesV2 {
		h.Write([]byte("sAlT"))
	}
	n := len(fileKey) + 5
	if n > 16 {
		n = 16
	}
	return h.Sum(nil)[:n]
}

func rc4Crypt(key, data []byte) []byte {
	c, err := rc4.NewCipher(key)
	if err != nil {
		panic(err) // key lengths here are always 1..256 bytes
	}
	out := make([]byte, len(data))
	c.XORKeyStream(out, data)
	return out
}

func xorKey(key []byte, b byte) []byte {
	out := make([]byte, len(key))
	for i := range key {
		out[i] = key[i] ^ b
	}
	return out
}

// aesCBCDecrypt decrypts IV-prefixed AES-CBC data with PKCS7 padding, for
// a 16- or 32-byte key.
func aesCBCDecrypt(key, data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, nil
	}
	if len(data) < 16 || len(data)%16 != 0 {
		return nil, errors.New("pdfcrypt: malformed encrypted data")
	}
	iv, ct := data[:16], data[16:]
	if len(ct) == 0 {
		return nil, nil
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	pt := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(pt, ct)
	return pkcs7Unpad(pt)
}
