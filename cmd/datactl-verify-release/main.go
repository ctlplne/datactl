// Command datactl-verify-release checks a datactl release offline: the
// signature of the release manifest and the SHA-256 of every file it lists.
//
// It uses only the Go standard library and shares no code with the product.
// Trust comes from the public key that the reader supplies; a key that sits next
// to the downloads proves nothing. The signed message is the fixed prefix
// "datactl/release-manifest/v1" and a zero byte, followed by the exact bytes
// of the manifest file; the signature is Ed25519 in base64.
package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const usage = `Usage: datactl-verify-release --key <key or file> --manifest <manifest> [--sig <file>] [--dir <directory>] [--all] [--signature-only]

  --key       The release public key you got from the datactl operator or vendor over a
              separate path, for example ed25519:release-manifest:... or a file that holds it.
  --manifest  The signed manifest, for example datactl_1.2.3_manifest.txt.
  --sig       The signature file (default: the manifest name with .sig added).
  --dir       Where the downloaded files are (default: the directory of the manifest).
              Every listed file that is there must match its size and SHA-256.
  --all       Fail when a listed file is missing.
  --signature-only  Check the signature and nothing else.

Exit codes: 0 valid, 1 invalid, 3 could not check.
`

const prefix = "datactl/release-manifest/v1\x00"

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	var keyArg, manifest, sigPath, dir string
	all, sigOnly := false, false
	for i := 0; i < len(args); i++ {
		name, val, hasVal := strings.Cut(args[i], "=")
		next := func() string {
			if hasVal {
				return val
			}
			if i+1 < len(args) {
				i++
				return args[i]
			}
			return ""
		}
		switch strings.TrimLeft(name, "-") {
		case "key":
			keyArg = next()
		case "manifest":
			manifest = next()
		case "sig":
			sigPath = next()
		case "dir":
			dir = next()
		case "all":
			all = true
		case "signature-only":
			sigOnly = true
		case "h", "help":
			fmt.Fprint(stdout, usage)
			return 0
		default:
			fmt.Fprintf(stderr, "unknown argument %q\n\n%s", args[i], usage)
			return 3
		}
	}
	if keyArg == "" || manifest == "" {
		fmt.Fprint(stderr, usage)
		return 3
	}
	if sigPath == "" {
		sigPath = manifest + ".sig"
	}
	if dir == "" {
		dir = filepath.Dir(manifest)
	}
	pub, err := readKey(keyArg)
	if err != nil {
		fmt.Fprintln(stderr, "key:", err)
		return 3
	}
	body, err := os.ReadFile(manifest)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 3
	}
	sigText, err := os.ReadFile(sigPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 3
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sigText)))
	if err != nil || len(sig) != ed25519.SignatureSize {
		fmt.Fprintln(stderr, "INVALID: the signature file is not a signature")
		return 1
	}
	if !ed25519.Verify(pub, append([]byte(prefix), body...), sig) {
		fmt.Fprintln(stderr, "INVALID: the manifest was not signed by this key")
		return 1
	}
	fmt.Fprintf(stdout, "signature ok (%s)\n", header(body, "trust-root"))
	if sigOnly {
		return 0
	}
	bad, checked, missing := 0, 0, 0
	sc := bufio.NewScanner(bytes.NewReader(body))
	for sc.Scan() {
		rest, ok := strings.CutPrefix(sc.Text(), "artifact: ")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) != 3 {
			fmt.Fprintf(stderr, "INVALID: malformed manifest line %q\n", sc.Text())
			return 1
		}
		want, size, name := f[0], f[1], f[2]
		if name != filepath.Base(name) || name == "." || name == ".." {
			fmt.Fprintf(stderr, "INVALID: the manifest lists %q, which is not a plain file name\n", name)
			return 1
		}
		got, n, err := hashFile(filepath.Join(dir, name))
		switch {
		case os.IsNotExist(err):
			missing++
			if all {
				fmt.Fprintf(stderr, "MISSING  %s\n", name)
				bad++
			}
		case err != nil:
			fmt.Fprintln(stderr, err)
			return 3
		case got != want || strconv.FormatInt(n, 10) != size:
			fmt.Fprintf(stderr, "MISMATCH %s\n", name)
			bad++
		default:
			checked++
			fmt.Fprintf(stdout, "ok       %s\n", name)
		}
	}
	if bad > 0 {
		fmt.Fprintf(stderr, "INVALID: %d file(s) do not match the signed manifest\n", bad)
		return 1
	}
	if checked == 0 {
		fmt.Fprintln(stderr, "INVALID: none of the listed files is here, so nothing was checked")
		return 1
	}
	fmt.Fprintf(stdout, "valid: %d file(s) match, %d listed file(s) not present\n", checked, missing)
	return 0
}

func header(body []byte, name string) string {
	for _, l := range strings.Split(string(body), "\n") {
		if v, ok := strings.CutPrefix(l, name+": "); ok {
			return name + " " + v
		}
	}
	return name + " unknown"
}

func readKey(arg string) (ed25519.PublicKey, error) {
	text := arg
	if b, err := os.ReadFile(arg); err == nil {
		text = string(b)
	}
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		parts := strings.SplitN(l, ":", 3)
		if len(parts) != 3 || parts[0] != "ed25519" || parts[1] != "release-manifest" {
			return nil, fmt.Errorf("a release key looks like ed25519:release-manifest:<base64>, not %q", l)
		}
		raw, err := base64.StdEncoding.DecodeString(parts[2])
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("the key bytes are not an Ed25519 public key")
		}
		return raw, nil
	}
	return nil, fmt.Errorf("no key found")
}

func hashFile(path string) (string, int64, error) {
	f, err := os.Open(path) //nolint:gosec // the person who runs this names the files
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), n, err
}
