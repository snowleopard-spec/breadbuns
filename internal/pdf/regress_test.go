package pdf

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"strings"
	"testing"
	"time"
)

// buildPDF assembles a classic-xref PDF from object bodies; bodies[i] becomes
// object i+1.
func buildPDF(trailer string, bodies ...string) []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n")
	off := make([]int, len(bodies))
	for i, body := range bodies {
		off[i] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, body)
	}
	x := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(bodies)+1)
	for _, o := range off {
		fmt.Fprintf(&b, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&b, "trailer\n<</Size %d /Root 1 0 R %s>>\nstartxref\n%d\n%%%%EOF", len(bodies)+1, trailer, x)
	return b.Bytes()
}

const (
	catalog = "<</Type/Catalog/Pages 2 0 R>>"
	pages   = "<</Type/Pages/Kids[]/Count 0>>"
)

func deflate(s string) string {
	var b bytes.Buffer
	w := zlib.NewWriter(&b)
	w.Write([]byte(s))
	w.Close()
	return b.String()
}

// Malformed files must be reported as errors (or read as far as possible),
// never crash or hang: one bad PDF would otherwise take down the whole batch.
func TestMalformedInputDoesNotPanicOrHang(t *testing.T) {
	xrefStream := func(dict, data string) []byte {
		return []byte(fmt.Sprintf("%%PDF-1.7\n1 0 obj\n<</Type/XRef/Root 1 0 R %s/Length %d>>stream\n%s\nendstream\nendobj\nstartxref\n9\n%%%%EOF",
			dict, len(data), data))
	}
	cases := map[string][]byte{
		"negative length":    buildPDF("", catalog, pages, "<</A (endstream )/Length -13>>stream\nabc\nendstream"),
		"overflowing length": buildPDF("", catalog, pages, "<</Length 99999999999999999999999>>stream\nabc\nendstream"),
		"negative W":         xrefStream("/W[1 -1 1]/Size 5", "abcdefgh"),
		"zero-width W":       xrefStream("/W[0 0 0]/Size 9000000000000000", "abcdefgh"),
		"zero columns": xrefStream("/W[1 1 1]/Size 5/Filter/FlateDecode/DecodeParms<</Predictor 2/Columns 0>>",
			deflate("abcdefgh")),
		"negative columns": xrefStream("/W[1 1 1]/Size 5/Filter/FlateDecode/DecodeParms<</Predictor 12/Columns -9>>",
			deflate("abcdefgh")),
		"huge columns": xrefStream("/W[1 1 1]/Size 5/Filter/FlateDecode/DecodeParms<</Predictor 12/Columns 4611686018427387904>>",
			deflate("abcdefgh")),
		"negative N": append(objStmPDF("/N -1/First 4", "4 0 <<>>"), ' '),
		"huge N":     append(objStmPDF("/N 4611686018427387904/First 4", "4 0 <<>>"), ' '),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			done := make(chan interface{}, 1)
			go func() {
				defer func() { done <- recover() }()
				if doc, err := Parse(data); err == nil {
					_, _ = Write(doc, WriteOptions{})
				}
			}()
			select {
			case p := <-done:
				if p != nil {
					t.Fatalf("panic: %v", p)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("hang")
			}
		})
	}
}

// objStmPDF returns a PDF whose object 4 lives in object stream 3, with the
// given extra dictionary entries and body for that stream.
func objStmPDF(dict, body string) []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n")
	var off [6]int
	for i, o := range []string{catalog, pages,
		fmt.Sprintf("<</Type/ObjStm%s/Length %d>>stream\n%s\nendstream", dict, len(body), body)} {
		off[i+1] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	off[5] = b.Len()
	rec := []byte{0, 0, 0, 0}
	for _, n := range []int{1, 2, 3} {
		rec = append(rec, 1, byte(off[n]>>8), byte(off[n]), 0)
	}
	rec = append(rec, 2, 0, 3, 0)
	rec = append(rec, 1, byte(off[5]>>8), byte(off[5]), 0)
	fmt.Fprintf(&b, "5 0 obj\n<</Type/XRef/Root 1 0 R/Size 6/W[1 2 1]/Length %d>>stream\n%s\nendstream\nendobj\nstartxref\n%d\n%%%%EOF",
		len(rec), rec, off[5])
	return b.Bytes()
}

// Sanity check for the helper: a good object stream is flattened.
func TestObjectStreamFlattened(t *testing.T) {
	doc, err := Parse(objStmPDF("/N 1/First 4", "4 0 (hello)"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Write(doc, WriteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(out, []byte("4 0 obj\n<68656C6C6F>")) {
		t.Fatalf("member lost:\n%s", out)
	}
}

// If an object stream cannot be read, its members would vanish from the
// rewritten file. That must be an error, because an unlock then replaces
// the original.
func TestUnreadableObjectStreamIsAnError(t *testing.T) {
	for name, data := range map[string][]byte{
		"unsupported filter": objStmPDF("/N 1/First 4/Filter/LZWDecode", "4 0 (hello)"),
		"truncated":          objStmPDF("/N 1/First 400", "4 0 (hello)"),
		"missing header":     objStmPDF("/N 2/First 4", "4 0 (hello)"),
	} {
		doc, err := Parse(data)
		if err != nil {
			t.Fatal(name, err)
		}
		if _, err := Write(doc, WriteOptions{}); err == nil {
			t.Errorf("%s: Write succeeded with objects missing", name)
		}
	}
}

// A document whose catalog or page tree cannot be read must not be
// "successfully" rewritten into an empty file.
func TestUnreadableCatalogIsAnError(t *testing.T) {
	good := buildPDF("", catalog, pages)
	for name, data := range map[string][]byte{
		"catalog": bytes.Replace(good, []byte("1 0 obj"), []byte("9 0 obj"), 1),
		"pages":   bytes.Replace(good, []byte("2 0 obj"), []byte("9 0 obj"), 1),
	} {
		doc, err := Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Write(doc, WriteOptions{}); err == nil {
			t.Errorf("%s: Write succeeded without it", name)
		}
	}
}

// An absurd object number must not make the writer pad the cross-reference
// table with billions of free entries.
func TestHugeObjectNumberIsRejected(t *testing.T) {
	data := buildPDF("", catalog, pages)
	data = bytes.Replace(data, []byte("trailer"), []byte("90000000000 1\n0000000009 00000 n \ntrailer"), 1)
	doc, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := Write(doc, WriteOptions{}); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected an error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("writer is padding the xref table")
	}
}

// A stream whose /Length is an indirect reference must use that length.
// Guessing from "endstream" loses a byte when the data ends in CR, and cuts
// the data short when it contains the word itself.
func TestIndirectLength(t *testing.T) {
	for _, body := range []string{"binary data\r", "ends in newline\n", "has endstream inside"} {
		data := buildPDF("", catalog, pages,
			"<</Length 4 0 R>>stream\n"+body+"\nendstream", fmt.Sprint(len(body)))
		doc, err := Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		s, _ := doc.Resolve(Ref{Num: 3}).(*Stream)
		if s == nil || string(s.Data) != body {
			t.Errorf("want %q, got %+v", body, s)
		}
	}
	// A self-referencing length must not recurse.
	doc, err := Parse(buildPDF("", catalog, pages, "<</Length 3 0 R>>stream\nabc\nendstream"))
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := doc.Resolve(Ref{Num: 3}).(*Stream); s == nil || string(s.Data) != "abc" {
		t.Errorf("self-referencing length: got %+v", s)
	}
}

// An object deleted by a later revision must stay deleted.
func TestDeletedObjectStaysDeleted(t *testing.T) {
	base := buildPDF("", catalog, pages, "(deleted text)")
	prev := strings.LastIndex(string(base), "xref\n0 ")
	x := len(base) + 1
	data := append(base, fmt.Sprintf("\nxref\n3 1\n0000000000 00001 f \ntrailer\n<</Size 4/Root 1 0 R/Prev %d>>\nstartxref\n%d\n%%%%EOF", prev, x)...)
	doc, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if v := doc.Resolve(Ref{Num: 3}); v != nil {
		t.Fatalf("deleted object came back: %v", v)
	}
}

// The /Contents of a signature dictionary is never encrypted (ISO 32000-2
// 7.6.2), so the transform must leave it alone.
func TestSignatureContentsNotTransformed(t *testing.T) {
	doc, err := Parse(buildPDF("", catalog, pages, "<</Type/Sig/ByteRange[0 1 2 3]/Contents<ABCD>/Reason(x)>>"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Write(doc, WriteOptions{Transform: func(Ref, bool, []byte) ([]byte, error) { return []byte{0xEE}, nil }})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(out, []byte("/Contents <ABCD>")) || !bytes.Contains(out, []byte("/Reason <EE>")) {
		t.Fatalf("unexpected output:\n%s", out)
	}
}

// Leaving out a single unreadable object is only acceptable when nothing in
// the document uses it.
func TestUnreadableObjectIsAnErrorWhenUsed(t *testing.T) {
	const root = "<</Type/Catalog/Pages 2 0 R/X 3 0 R>>"
	const bad = "<</A --5>>"
	inStream := func(root, member string) []byte {
		data := string(objStmPDF("/N 1/First 4", member))
		// Same length, so the offsets in the file stay right.
		return []byte(strings.Replace(data, catalog, root, 1))
	}
	usesMember := "<</Pages 2 0 R/Abcd 4 0 R>>  "
	for _, tc := range []struct {
		name string
		data []byte
		fail bool
	}{
		{"used", buildPDF("", root, pages, bad), true},
		{"used indirectly", buildPDF("", root, pages, "[4 0 R]", bad), true},
		{"used by trailer", buildPDF("/Info 3 0 R", catalog, pages, bad), true},
		{"wrong offset", bytes.Replace(buildPDF("", root, pages, "(x)"), []byte("3 0 obj"), []byte("8 0 obj"), 1), true},
		{"member used", inStream(usesMember, "4 0 --5"), true},
		{"member absent", inStream(usesMember, "9 0 (x)"), true},
		{"member fine", inStream(usesMember, "4 0 (x)"), false},
		{"member null", inStream(usesMember, "4 0 null"), false},
		{"unused", buildPDF("", catalog, pages, bad), false},
		{"used only by an unused object", buildPDF("", catalog, pages, "[4 0 R]", bad), false},
		{"null", buildPDF("", root, pages, "null"), false},
		{"empty", buildPDF("", root, pages, ""), false},
		{"missing", buildPDF("", root, pages), false},
		{"only a stream length", buildPDF("", root, pages, "<</Length 4 0 R>>stream\nabc\nendstream", bad), false},
	} {
		doc, err := Parse(tc.data)
		if err != nil {
			t.Fatal(tc.name, err)
		}
		if _, err := Write(doc, WriteOptions{}); (err != nil) != tc.fail {
			t.Errorf("%s: error = %v, want failure %v", tc.name, err, tc.fail)
		}
	}
}
