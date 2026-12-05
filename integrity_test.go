package age

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"filippo.io/age/internal/format"
	"filippo.io/age/internal/stream"
)

func encryptString(t *testing.T, plaintext string, recipients ...Recipient) []byte {
	t.Helper()
	buf := &bytes.Buffer{}
	w, err := Encrypt(buf, recipients...)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(plaintext)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// splitHeader splits an age file into its header lines (intro, stanza lines,
// and footer) and the remaining payload bytes.
func splitHeader(t *testing.T, file []byte) (lines []string, rest []byte) {
	t.Helper()
	i := bytes.Index(file, []byte("\n--- "))
	if i < 0 {
		t.Fatal("header footer not found")
	}
	end := bytes.IndexByte(file[i+1:], '\n')
	if end < 0 {
		t.Fatal("header footer line not terminated")
	}
	header := string(file[:i+1+end+1])
	lines = strings.Split(strings.TrimSuffix(header, "\n"), "\n")
	return lines, file[i+1+end+1:]
}

func joinHeader(lines []string, rest []byte) []byte {
	return append([]byte(strings.Join(lines, "\n")+"\n"), rest...)
}

// flipFirstChar replaces the first character of a base64 line with a
// different valid base64 character.
func flipFirstChar(s string) string {
	repl := byte('A')
	if s[0] == 'A' {
		repl = 'B'
	}
	return string(repl) + s[1:]
}

// twoRecipientFile returns an age file encrypted to id (for which we hold
// the identity) and to other (for which we don't), along with both
// identities. The header layout is: intro, id stanza (2 lines), other stanza
// (2 lines), header-bind stanza (2 lines), footer.
func twoRecipientFile(t *testing.T, plaintext string) (file []byte, id, other *X25519Identity) {
	t.Helper()
	var err error
	id, err = GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	other, err = GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	file = encryptString(t, plaintext, id.Recipient(), other.Recipient())
	return file, id, other
}

func expectIntegrityError(t *testing.T, file []byte, id Identity, location, reason string) {
	t.Helper()
	_, err := Decrypt(bytes.NewReader(file), id)
	if err == nil {
		t.Fatal("expected decryption to fail")
	}
	var hiErr *HeaderIntegrityError
	if !errors.As(err, &hiErr) {
		t.Fatalf("expected HeaderIntegrityError, got %T: %v", err, err)
	}
	if hiErr.Location != location {
		t.Errorf("Location = %q, want %q", hiErr.Location, location)
	}
	if !strings.Contains(hiErr.Reason, reason) {
		t.Errorf("Reason = %q, want it to contain %q", hiErr.Reason, reason)
	}
}

func TestHeaderBindingRoundtrip(t *testing.T) {
	id, err := GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	file := encryptString(t, "hello, integrity", id.Recipient())
	if !bytes.Contains(file, []byte("-> "+format.BindingStanzaType+" ")) {
		t.Fatal("encrypted file does not contain a header-bind stanza")
	}
	hdr, _, err := format.Parse(bytes.NewReader(file))
	if err != nil {
		t.Fatal(err)
	}
	if hdr.Binding == nil {
		t.Fatal("parsed header has no binding stanza")
	}
	r, err := Decrypt(bytes.NewReader(file), id)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello, integrity" {
		t.Errorf("got %q", got)
	}
}

// TestHeaderBindingLegacyFile ensures files produced before the introduction
// of the header binding (no header-bind stanza) still decrypt.
func TestHeaderBindingLegacyFile(t *testing.T) {
	id, err := GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	fileKey := make([]byte, fileKeySize)
	rand.Read(fileKey)
	stanzas, err := id.Recipient().Wrap(fileKey)
	if err != nil {
		t.Fatal(err)
	}
	hdr := &format.Header{}
	for _, s := range stanzas {
		hdr.Recipients = append(hdr.Recipients, (*format.Stanza)(s))
	}
	if hdr.MAC, err = headerMAC(fileKey, hdr); err != nil {
		t.Fatal(err)
	}
	buf := &bytes.Buffer{}
	if err := hdr.Marshal(buf); err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, streamNonceSize)
	rand.Read(nonce)
	buf.Write(nonce)
	w, err := stream.NewEncryptWriter(streamKey(fileKey, nonce), buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("legacy")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	r, err := Decrypt(bytes.NewReader(buf.Bytes()), id)
	if err != nil {
		t.Fatalf("legacy file failed to decrypt: %v", err)
	}
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "legacy" {
		t.Errorf("got %q", got)
	}
}

// TestHeaderBindingOldImplementationCompat simulates a decryptor that
// predates the header binding: it treats the header-bind stanza as an
// ordinary unrecognized recipient stanza, verifies the header MAC over all
// stanzas, and derives the payload key only from the file key and nonce.
func TestHeaderBindingOldImplementationCompat(t *testing.T) {
	id, err := GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	file := encryptString(t, "compat", id.Recipient())

	hdr, payload, err := format.Parse(bytes.NewReader(file))
	if err != nil {
		t.Fatal(err)
	}
	fileKey, err := unwrapFileKey(hdr, id)
	if err != nil {
		t.Fatal(err)
	}
	// The legacy MAC is computed over all stanzas, including the
	// header-bind stanza in its serialized position (after the recipients).
	legacyHdr := &format.Header{
		Recipients: append(slices.Clone(hdr.Recipients), hdr.Binding),
	}
	mac, err := headerMAC(fileKey, legacyHdr)
	if err != nil {
		t.Fatal(err)
	}
	if !hmac.Equal(mac, hdr.MAC) {
		t.Fatal("header MAC does not verify when the binding stanza is treated as a regular stanza")
	}
	nonce := make([]byte, streamNonceSize)
	if _, err := io.ReadFull(payload, nonce); err != nil {
		t.Fatal(err)
	}
	r, err := stream.NewDecryptReader(streamKey(fileKey, nonce), payload)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "compat" {
		t.Errorf("got %q", got)
	}
}

func TestHeaderBindingStanzaDeleted(t *testing.T) {
	file, id, _ := twoRecipientFile(t, "deleted stanza")
	lines, rest := splitHeader(t, file)
	// Remove the second recipient stanza (opening line and body line).
	if !strings.HasPrefix(lines[3], "-> X25519") {
		t.Fatalf("unexpected header layout: %q", lines[3])
	}
	lines = slices.Delete(lines, 3, 5)
	expectIntegrityError(t, joinHeader(lines, rest), id,
		"header recipient stanza section", "deleted or added")
}

func TestHeaderBindingStanzaReordered(t *testing.T) {
	file, id, _ := twoRecipientFile(t, "reordered stanzas")
	lines, rest := splitHeader(t, file)
	// Swap the two recipient stanzas.
	lines[1], lines[3] = lines[3], lines[1]
	lines[2], lines[4] = lines[4], lines[2]
	expectIntegrityError(t, joinHeader(lines, rest), id,
		"header recipient stanza section", "reordered")
}

func TestHeaderBindingStanzaModified(t *testing.T) {
	file, id, _ := twoRecipientFile(t, "modified stanza")
	lines, rest := splitHeader(t, file)
	// Modify the body of the second recipient stanza (which belongs to the
	// unknown identity, so unwrapping the first stanza still succeeds).
	lines[4] = flipFirstChar(lines[4])
	expectIntegrityError(t, joinHeader(lines, rest), id,
		"header recipient stanza section", "modified")
}

func TestHeaderBindingTagReplaced(t *testing.T) {
	file, id, _ := twoRecipientFile(t, "replaced tag")
	lines, rest := splitHeader(t, file)
	// Replace the binding tag (the body line of the header-bind stanza).
	if !strings.HasPrefix(lines[5], "-> "+format.BindingStanzaType) {
		t.Fatalf("unexpected header layout: %q", lines[5])
	}
	lines[6] = flipFirstChar(lines[6])
	expectIntegrityError(t, joinHeader(lines, rest), id,
		"header-bind stanza", "replaced or forged")
}

func TestHeaderBindingStanzaBindingDeleted(t *testing.T) {
	file, id, _ := twoRecipientFile(t, "binding deleted")
	lines, rest := splitHeader(t, file)
	// Remove the header-bind stanza. The header MAC was computed over it,
	// so the file is rejected at the MAC check.
	lines = slices.Delete(lines, 5, 7)
	_, err := Decrypt(bytes.NewReader(joinHeader(lines, rest)), id)
	if err == nil {
		t.Fatal("expected decryption to fail")
	}
	if !strings.Contains(err.Error(), "bad header MAC") {
		t.Fatalf("expected bad header MAC error, got: %v", err)
	}
}

func TestHeaderBindingEmptyHeader(t *testing.T) {
	id, err := GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt(bytes.NewReader(nil), id); err == nil {
		t.Fatal("expected decryption of an empty file to fail")
	} else if !strings.Contains(err.Error(), "empty") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestHeaderBindingReaderAt(t *testing.T) {
	file, id, _ := twoRecipientFile(t, "reader at")
	r, size, err := DecryptReaderAt(bytes.NewReader(file), int64(len(file)), id)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(io.NewSectionReader(r, 0, size))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "reader at" {
		t.Errorf("got %q", got)
	}

	lines, rest := splitHeader(t, file)
	lines[1], lines[3] = lines[3], lines[1]
	lines[2], lines[4] = lines[4], lines[2]
	tampered := joinHeader(lines, rest)
	_, _, err = DecryptReaderAt(bytes.NewReader(tampered), int64(len(tampered)), id)
	var hiErr *HeaderIntegrityError
	if !errors.As(err, &hiErr) {
		t.Fatalf("expected HeaderIntegrityError, got %T: %v", err, err)
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) { return len(p), nil }

// TestHeaderBindingPerformance ensures that header verification completes
// well within 10ms even for a 1 GiB file, i.e. that it only depends on the
// (small) header and doesn't require reading the payload.
func TestHeaderBindingPerformance(t *testing.T) {
	id, err := GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	fileKey := make([]byte, fileKeySize)
	rand.Read(fileKey)
	nonce := make([]byte, streamNonceSize)
	rand.Read(nonce)
	hdr, err := encryptHdr(fileKey, nonce, id.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	buf := &bytes.Buffer{}
	if err := hdr.Marshal(buf); err != nil {
		t.Fatal(err)
	}
	buf.Write(nonce)
	// A 1 GiB payload that Decrypt must not need to read to verify the
	// header.
	src := io.MultiReader(bytes.NewReader(buf.Bytes()), io.LimitReader(zeroReader{}, 1<<30))

	start := time.Now()
	if _, err := Decrypt(src, id); err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)
	t.Logf("header verification of a 1 GiB file took %v", elapsed)
	if elapsed > 10*time.Millisecond {
		t.Fatalf("header verification took %v, exceeding the 10ms budget", elapsed)
	}
}
