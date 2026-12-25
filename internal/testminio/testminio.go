// Package testminio gives tests a real S3-compatible object store.
//
// With DATACTL_TEST_S3_ENDPOINT (and _ACCESS_KEY and _SECRET_KEY) set, tests
// use that server and need permission to create buckets. Otherwise the package
// starts the minio program from PATH with its data in a temporary directory, on
// loopback and random ports, and stops exactly that process. A missing program
// fails the test with an explanation; it never skips.
package testminio

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
)

// Server is a running object store and its administrator.
type Server struct {
	Endpoint, Access, Secret string
}

// Hex returns n random bytes as text.
func Hex(t testing.TB, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// Start returns a server of its own for one test.
func Start(t testing.TB) *Server {
	t.Helper()
	if ep := os.Getenv("DATACTL_TEST_S3_ENDPOINT"); ep != "" {
		s := &Server{Endpoint: ep, Access: os.Getenv("DATACTL_TEST_S3_ACCESS_KEY"), Secret: os.Getenv("DATACTL_TEST_S3_SECRET_KEY")}
		if s.Access == "" || s.Secret == "" {
			t.Fatal("DATACTL_TEST_S3_ENDPOINT needs DATACTL_TEST_S3_ACCESS_KEY and DATACTL_TEST_S3_SECRET_KEY")
		}
		return s
	}
	bin, err := exec.LookPath("minio")
	if err != nil {
		t.Fatalf("this test needs the minio program on PATH (brew install minio) or DATACTL_TEST_S3_ENDPOINT set to a server on which it may create buckets: %v", err)
	}
	s := &Server{Access: "root" + Hex(t, 4), Secret: Hex(t, 16)}
	var last error
	for range 3 {
		api, console := freeAddr(t), freeAddr(t)
		var out bytes.Buffer
		cmd := exec.Command(bin, "server", t.TempDir(), "--address", api, "--console-address", console, "--quiet") //nolint:gosec // found on PATH by this test helper
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "MINIO_ROOT_USER=" + s.Access, "MINIO_ROOT_PASSWORD=" + s.Secret, "MINIO_UPDATE=off"}
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Start(); err != nil {
			t.Fatalf("start minio: %v", err)
		}
		exited := make(chan struct{})
		go func() { _ = cmd.Wait(); close(exited) }()
		stop := func() {
			_ = cmd.Process.Kill()
			<-exited
		}
		t.Cleanup(stop)
		if last = ready("http://"+api, exited); last == nil {
			s.Endpoint = "http://" + api
			return s
		}
		stop()
		last = fmt.Errorf("%w: %s", last, strings.TrimSpace(out.String()))
		if !strings.Contains(last.Error(), "address already in use") {
			break
		}
	}
	t.Fatalf("minio did not start: %v", last)
	return nil
}

func ready(address string, exited <-chan struct{}) error {
	for deadline := time.Now().Add(60 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		select {
		case <-exited:
			return errors.New("minio ended")
		default:
		}
		if status(address+"/minio/health/ready") == http.StatusOK && answers(address) {
			return nil
		}
	}
	return errors.New("minio was not ready within a minute")
}

// answers says whether the server takes requests. MinIO calls itself ready a
// moment before it does and answers 503 in between. A request without a
// signature is refused with 403 as soon as it takes any.
func answers(address string) bool {
	s := status(address + "/")
	return s != 0 && s != http.StatusServiceUnavailable
}

func status(address string) int {
	resp, err := http.Get(address) //nolint:gosec // loopback
	if err != nil {
		return 0
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func freeAddr(t testing.TB) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().String()
}

// Client talks to the server with some credentials.
func (s *Server) Client(access, secret, token string) *awss3.Client {
	return awss3.New(awss3.Options{Region: "us-east-1", BaseEndpoint: aws.String(s.Endpoint), UsePathStyle: true,
		Credentials: credentials.NewStaticCredentialsProvider(access, secret, token), RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired})
}
