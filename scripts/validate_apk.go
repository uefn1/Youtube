package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"hash/adler32"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unicode/utf16"
	"sync"
)

const (
	baseAPK = "youtube-base.apk"
	patchedAPK = "youtube-autoscroll-unsigned.apk"
	decodedDir = "go-validation-decoded"
)

func fail(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL:", err)
		os.Exit(1)
	}
}

func readEntry(z *zip.ReadCloser, name string) ([]byte, error) {
	for _, f := range z.File {
		if f.Name == name {
			r, err := f.Open()
			if err != nil { return nil, err }
			defer r.Close()
			return io.ReadAll(r)
		}
	}
	return nil, fmt.Errorf("missing ZIP entry %s", name)
}

func validateDEX(name string, b []byte) error {
	if len(b) < 112 || !bytes.Equal(b[:4], []byte{'d','e','x','\n'}) || b[7] != 0 {
		return fmt.Errorf("%s: invalid DEX magic/header", name)
	}
	if b[4] < '0' || b[4] > '9' || b[5] < '0' || b[5] > '9' || b[6] < '0' || b[6] > '9' {
		return fmt.Errorf("%s: invalid DEX version", name)
	}
	if int(binary.LittleEndian.Uint32(b[32:36])) != len(b) ||
		binary.LittleEndian.Uint32(b[36:40]) != 112 ||
		binary.LittleEndian.Uint32(b[40:44]) != 0x12345678 {
		return fmt.Errorf("%s: invalid size/header/endian", name)
	}
	sum := sha1.Sum(b[32:])
	if !bytes.Equal(b[12:32], sum[:]) {
		return fmt.Errorf("%s: SHA-1 mismatch", name)
	}
	if binary.LittleEndian.Uint32(b[8:12]) != adler32.Checksum(b[12:]) {
		return fmt.Errorf("%s: Adler32 mismatch", name)
	}
	count := binary.LittleEndian.Uint32(b[56:60])
	off := binary.LittleEndian.Uint32(b[60:64])
	if count > 0 && (off < 112 || uint64(off)+uint64(count)*4 > uint64(len(b))) {
		return fmt.Errorf("%s: string_ids outside file", name)
	}
	return nil
}

func inspectArchives() error {
	base, err := zip.OpenReader(baseAPK)
	if err != nil { return err }
	defer base.Close()
	out, err := zip.OpenReader(patchedAPK)
	if err != nil { return err }
	defer out.Close()

	checkZip := func(z *zip.ReadCloser, label string) (map[string][]byte, error) {
		seen := map[string]bool{}
		dex := map[string][]byte{}
		for _, f := range z.File {
			if seen[f.Name] { return nil, fmt.Errorf("%s: duplicate ZIP entry %s", label, f.Name) }
			seen[f.Name] = true
			r, e := f.Open()
			if e != nil { return nil, e }
			var data []byte
			if strings.HasPrefix(f.Name, "classes") && strings.HasSuffix(f.Name, ".dex") {
				data, e = io.ReadAll(r)
			} else {
				_, e = io.Copy(io.Discard, r)
			}
			r.Close()
			if e != nil { return nil, fmt.Errorf("%s: %s: %w", label, f.Name, e) }
			if data != nil { dex[f.Name] = data }
		}
		return dex, nil
	}
	original, err := checkZip(base, "base")
	if err != nil { return err }
	modified, err := checkZip(out, "patched")
	if err != nil { return err }

	changed := 0
	for i := 1; i <= 8; i++ {
		name := "classes.dex"
		if i > 1 { name = fmt.Sprintf("classes%d.dex", i) }
		src, ok1 := original[name]
		dst, ok2 := modified[name]
		if !ok1 || !ok2 { return fmt.Errorf("required multidex entry missing: %s", name) }
		if err := validateDEX(name, dst); err != nil { return err }
		if !bytes.Equal(src, dst) {
			if name != "classes2.dex" && name != "classes6.dex" { return fmt.Errorf("unexpected DEX modification: %s", name) }
			changed++
		}
	}
	if changed != 2 { return fmt.Errorf("expected classes2.dex and classes6.dex to change; changed=%d", changed) }
	fmt.Println("PASS: ZIP CRC, duplicate entries, all 8 DEX headers/checksums, DEX byte comparison")
	return nil
}

func decodeAPK() error {
	_ = os.RemoveAll(decodedDir)
	cmd := exec.Command("java", "-Xmx6g", "-jar", "apktool.jar", "d", "-f", patchedAPK, "-o", decodedDir)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil { return fmt.Errorf("apktool decode: %w", err) }
	return nil
}

func readAXMLStrings(data []byte) ([]string, error) {
	if len(data) < 8 || binary.LittleEndian.Uint16(data[:2]) != 0x0003 {
		return nil, fmt.Errorf("invalid binary AndroidManifest.xml")
	}
	for pos := 8; pos+8 <= len(data); {
		typ := binary.LittleEndian.Uint16(data[pos:pos+2])
		header := int(binary.LittleEndian.Uint16(data[pos+2:pos+4]))
		size := int(binary.LittleEndian.Uint32(data[pos+4:pos+8]))
		if size < 8 || pos+size > len(data) { return nil, fmt.Errorf("invalid AXML chunk") }
		if typ == 0x0001 {
			if header < 28 { return nil, fmt.Errorf("invalid string pool header") }
			count := int(binary.LittleEndian.Uint32(data[pos+8:pos+12]))
			flags := binary.LittleEndian.Uint32(data[pos+16:pos+20])
			stringsStart := int(binary.LittleEndian.Uint32(data[pos+20:pos+24]))
			if count < 0 || pos+header+count*4 > pos+size || stringsStart >= size {
				return nil, fmt.Errorf("invalid string pool bounds")
			}
			out := make([]string, count)
			for i := 0; i < count; i++ {
				rel := int(binary.LittleEndian.Uint32(data[pos+header+i*4:]))
				cur := pos + stringsStart + rel
				if cur < pos || cur >= pos+size { return nil, fmt.Errorf("invalid string offset") }
				if flags&0x100 != 0 {
					_, cur = readULEB(data, cur)
					n, next := readULEB(data, cur); cur = next
					if n < 0 || cur+n > pos+size { return nil, fmt.Errorf("invalid UTF-8 string") }
					out[i] = string(data[cur:cur+n])
				} else {
					n, next := readAXML16(data, cur); cur = next
					if n&0x8000 != 0 {
						n = ((n & 0x7fff) << 16)
						lo, next := readAXML16(data, cur); cur = next; n |= lo
					}
					if n < 0 || cur+n*2 > pos+size { return nil, fmt.Errorf("invalid UTF-16 string") }
					u := make([]uint16, n)
					for j := range u { u[j] = binary.LittleEndian.Uint16(data[cur+j*2:]) }
					out[i] = string(utf16.Decode(u))
				}
			}
			return out, nil
		}
		pos += size
	}
	return nil, fmt.Errorf("AndroidManifest string pool not found")
}

func readAXML16(b []byte, pos int) (int, int) {
	return int(binary.LittleEndian.Uint16(b[pos:pos+2])), pos+2
}
func readULEB(b []byte, pos int) (int, int) {
	v, shift := 0, 0
	for {
		x := int(b[pos]); pos++
		v |= (x & 0x7f) << shift
		if x&0x80 == 0 { return v, pos }
		shift += 7
	}
}

func inspectManifest() error {
	z, err := zip.OpenReader(patchedAPK)
	if err != nil { return err }
	defer z.Close()
	raw, err := readEntry(z, "AndroidManifest.xml")
	if err != nil { return err }
	// Validate the actual binary manifest. Apktool may normalize its decoded
	// package using apktool.yml metadata, so decoded XML is not authoritative.
	stringsInPool, err := readAXMLStrings(raw)
	if err != nil { return err }
	foundManifest, foundPackage := false, false
	for _, s := range stringsInPool {
		if s == "manifest" { foundManifest = true }
		if s == "com.github.android.youtube" { foundPackage = true }
	}
	if !foundManifest || !foundPackage {
		return fmt.Errorf("binary manifest package string missing (manifest=%t package=%t)", foundManifest, foundPackage)
	}
	// Confirm the exact package attribute belongs to the <manifest> start tag.
	for pos := 8; pos+16 <= len(raw); {
		typ := binary.LittleEndian.Uint16(raw[pos:pos+2])
		size := int(binary.LittleEndian.Uint32(raw[pos+4:pos+8]))
		if size < 8 || pos+size > len(raw) { return fmt.Errorf("invalid AXML chunk bounds") }
		if typ == 0x0102 {
			ext := pos+16
			if ext+20 <= pos+size {
				tagIdx := binary.LittleEndian.Uint32(raw[ext+4:ext+8])
				if int(tagIdx) < len(stringsInPool) && stringsInPool[tagIdx] == "manifest" {
					attrStart := int(binary.LittleEndian.Uint16(raw[ext+8:ext+10]))
					attrSize := int(binary.LittleEndian.Uint16(raw[ext+10:ext+12]))
					attrCount := int(binary.LittleEndian.Uint16(raw[ext+12:ext+14]))
					base := ext+attrStart
					for i:=0; i<attrCount; i++ {
						a := base+i*attrSize
						if attrSize < 20 || a+20 > pos+size { return fmt.Errorf("invalid manifest attribute") }
						nameIdx := binary.LittleEndian.Uint32(raw[a+4:a+8])
						valueIdx := binary.LittleEndian.Uint32(raw[a+8:a+12])
						if int(nameIdx) < len(stringsInPool) && stringsInPool[nameIdx] == "package" &&
							int(valueIdx) < len(stringsInPool) && stringsInPool[valueIdx] == "com.github.android.youtube" {
							fmt.Println("PASS: binary manifest package ID (separate app)")
							return nil
						}
					}
				}
			}
		}
		pos += size
	}
	return fmt.Errorf("binary <manifest package> attribute is not com.github.android.youtube")
}

func inspectSmali() error {
	primesPath := filepath.Join(decodedDir, "smali_classes2", "aald.smali")
	primesBytes, err := os.ReadFile(primesPath)
	if err != nil { return err }
	primes := string(primesBytes)
	for _, needle := range []string{
		`const-string v37, "com.github.android.youtube"`,
		`const-string v1, "com.github.android.youtube"`,
		"if-eqz v0, :primes_allowlist_original",
		":primes_allowlist_original",
		"filled-new-array/range {v1 .. v38}, [Ljava/lang/String;",
	} {
		if !strings.Contains(primes, needle) {
			return fmt.Errorf("Primes allowlist patch missing from classes2.dex source: %s", needle)
		}
	}
	p := filepath.Join(decodedDir, "smali_classes6", "auqa.smali")
	b, err := os.ReadFile(p)
	if err != nil { return err }
	s := string(b)
	checks := []string{
		"invoke-virtual {v0}, Lauqb;->ac()V",
		"const/4 v2, 0x7",
		"if-eqz v6, :",
		"if-nez v7, :",
	}
	for _, needle := range checks {
		if !strings.Contains(s, needle) { return fmt.Errorf("Smali missing expected instruction: %s", needle) }
	}
	fmt.Println("PASS: Primes allowlist in classes2.dex; ENDED detection and fallback in classes6.dex")
	return nil
}

func main() {
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	wg.Add(2)
	go func() { defer wg.Done(); errs <- inspectArchives() }()
	go func() { defer wg.Done(); errs <- decodeAPK() }()
	wg.Wait()
	close(errs)
	for err := range errs { fail(err) }

	// The single decode feeds two independent checks, which run concurrently.
	errs = make(chan error, 2)
	wg.Add(2)
	go func() { defer wg.Done(); errs <- inspectManifest() }()
	go func() { defer wg.Done(); errs <- inspectSmali() }()
	wg.Wait()
	close(errs)
	for err := range errs { fail(err) }
	fmt.Println("ALL GO VALIDATIONS PASSED")
}
