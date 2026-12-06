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
	original, err := checkZip(&base, "base")
	if err != nil { return err }
	modified, err := checkZip(&out, "patched")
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
			if name != "classes6.dex" { return fmt.Errorf("unexpected DEX modification: %s", name) }
			changed++
		}
	}
	if changed != 1 { return fmt.Errorf("expected only classes6.dex to change; changed=%d", changed) }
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

func inspectManifest() error {
	b, err := os.ReadFile(filepath.Join(decodedDir, "AndroidManifest.xml"))
	if err != nil { return err }
	if !bytes.Contains(b, []byte(`package="com.google.android.youtub3"`)) {
		return fmt.Errorf("manifest package ID mismatch")
	}
	fmt.Println("PASS: decoded manifest package ID")
	return nil
}

func inspectSmali() error {
	p := filepath.Join(decodedDir, "smali_classes6", "auqa.smali")
	b, err := os.ReadFile(p)
	if err != nil { return err }
	s := string(b)
	checks := []string{
		"invoke-virtual {v0}, Lauqb;->ac()V",
		"const/4 v2, 0x7",
		"if-eqz v6, :auto_next_done",
		"if-nez v7, :auto_next_done",
	}
	for _, needle := range checks {
		if !strings.Contains(s, needle) { return fmt.Errorf("Smali missing expected instruction: %s", needle) }
	}
	fmt.Println("PASS: ENDED detection, navigation guards, fallback call")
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
