package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestParseCLI(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want cliOptions
	}{
		{
			name: "defaults",
			args: []string{"example.com"},
			want: cliOptions{hostname: "example.com", port: 22},
		},
		{
			name: "all options",
			args: []string{"-i", "key.pub", "-p", "2222", "-P", "secret", "alice@example.com"},
			want: cliOptions{hostname: "example.com", username: "alice", identityFile: "key.pub", password: "secret", port: 2222},
		},
		{
			name: "attached option values",
			args: []string{"-ikey.pub", "-p=2222", "-P=-secret", "alice@example.com"},
			want: cliOptions{hostname: "example.com", username: "alice", identityFile: "key.pub", password: "-secret", port: 2222},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := parseCLI(test.args)
			if err != nil {
				t.Fatalf("parseCLI() error = %v", err)
			}
			if got != test.want {
				t.Fatalf("parseCLI() = %#v, want %#v", got, test.want)
			}
		})
	}
}

func TestParseCLIRejectsInvalidTargetsAndPorts(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"a@b@c"},
		{"-p", "nope", "host"},
		{"-p", "70000", "host"},
		{"host", "extra"},
	} {
		if _, err := parseCLI(args); err == nil {
			t.Fatalf("parseCLI(%q) unexpectedly succeeded", args)
		}
	}
}

func TestVersionFlag(t *testing.T) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	if status := run([]string{"--version"}, &stdout, &stderr); status != 0 {
		t.Fatalf("run() status = %d, stderr = %q", status, stderr.String())
	}
	if !strings.HasSuffix(stdout.String(), " "+programVersion+"\n") {
		t.Fatalf("version output = %q", stdout.String())
	}
}

func TestShellQuote(t *testing.T) {
	got := shellQuote("a'b c")
	want := `'a'"'"'b c'`
	if got != want {
		t.Fatalf("shellQuote() = %q, want %q", got, want)
	}
}

func TestEnsureSSHKey(t *testing.T) {
	directory := filepath.Join(t.TempDir(), ".ssh")
	publicPath := filepath.Join(directory, "id_rsa.pub")
	privatePath := filepath.Join(directory, "id_rsa")
	var output bytes.Buffer
	d := &DeployKey{stdout: &output}

	if err := d.ensureSSHKey(directory, publicPath, privatePath); err != nil {
		t.Fatalf("ensureSSHKey() error = %v", err)
	}
	privateData, err := os.ReadFile(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := ssh.ParsePrivateKey(privateData)
	if err != nil {
		t.Fatalf("generated private key is invalid: %v", err)
	}
	publicData, err := os.ReadFile(publicPath)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, _, _, _, err := ssh.ParseAuthorizedKey(publicData)
	if err != nil {
		t.Fatalf("generated public key is invalid: %v", err)
	}
	if !bytes.Equal(privateKey.PublicKey().Marshal(), publicKey.Marshal()) {
		t.Fatal("public and private key do not form a pair")
	}
	block, _ := pem.Decode(privateData)
	if block == nil {
		t.Fatal("private key is not PEM encoded")
	}
	rsaKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("private key is not PKCS#1 RSA: %v", err)
	}
	if rsaKey.N.BitLen() != 4096 {
		t.Fatalf("RSA key has %d bits, want 4096", rsaKey.N.BitLen())
	}
	info, err := os.Stat(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("private key mode = %o, want 600", info.Mode().Perm())
	}
	if !strings.Contains(output.String(), "SSH 密钥已生成") {
		t.Fatalf("missing generation message: %q", output.String())
	}
}

func TestReadPasswordPreservesSpaces(t *testing.T) {
	var output bytes.Buffer
	d := &DeployKey{
		stdin:  strings.NewReader("a password with spaces\nsecond\n"),
		stdout: &output,
	}
	first, err := d.readPassword("password: ")
	if err != nil {
		t.Fatal(err)
	}
	second, err := d.readPassword("password: ")
	if err != nil {
		t.Fatal(err)
	}
	if first != "a password with spaces" || second != "second" {
		t.Fatalf("passwords = %q, %q", first, second)
	}
}

func TestLocalKeyTrimsWhitespace(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "key.pub")
	if err := os.WriteFile(keyPath, []byte("  ssh-rsa AAAA comment\r\n"), 0644); err != nil {
		t.Fatal(err)
	}
	d := &DeployKey{LocalKeyPath: keyPath}
	got, err := d.localKey()
	if err != nil {
		t.Fatal(err)
	}
	if got != "ssh-rsa AAAA comment" {
		t.Fatalf("localKey() = %q", got)
	}
}

func TestDeployEndToEnd(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the test SSH server executes commands with sh")
	}
	remoteHome := t.TempDir()
	host, port := startTestSSHServer(t, remoteHome, "secret")
	localKeyPath := filepath.Join(t.TempDir(), "test.pub")
	key := "ssh-rsa AAAATEST comment with ' and $(touch should-not-exist)"
	if err := os.WriteFile(localKeyPath, []byte(key+"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	var output bytes.Buffer
	d := &DeployKey{
		Hostname:      host,
		Username:      "alice",
		Password:      "secret",
		Port:          port,
		LocalKeyPath:  localKeyPath,
		RemoteKeyPath: defaultRemoteKeyPath,
		stdin:         strings.NewReader(""),
		stdout:        &output,
		stderr:        &output,
	}
	if err := d.Deploy(); err != nil {
		t.Fatalf("first Deploy() error = %v\noutput:\n%s", err, output.String())
	}
	authorizedKeysPath := filepath.Join(remoteHome, ".ssh", "authorized_keys")
	data, err := os.ReadFile(authorizedKeysPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != key+"\n" {
		t.Fatalf("authorized_keys = %q, want %q", data, key+"\n")
	}
	info, err := os.Stat(authorizedKeysPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("authorized_keys mode = %o, want 600", info.Mode().Perm())
	}
	if _, err := os.Stat(filepath.Join(remoteHome, "should-not-exist")); !os.IsNotExist(err) {
		t.Fatal("public key comment was interpreted as a shell command")
	}

	output.Reset()
	if err := d.Deploy(); err != nil {
		t.Fatalf("second Deploy() error = %v\noutput:\n%s", err, output.String())
	}
	if !strings.Contains(output.String(), "already exists") ||
		!strings.Contains(output.String(), "Number of keys copied:  0") {
		t.Fatalf("second deployment did not report deduplication:\n%s", output.String())
	}
}

func startTestSSHServer(t *testing.T, home, password string) (string, int) {
	t.Helper()
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	config := &ssh.ServerConfig{
		PasswordCallback: func(metadata ssh.ConnMetadata, supplied []byte) (*ssh.Permissions, error) {
			if metadata.User() == "alice" && string(supplied) == password {
				return nil, nil
			}
			return nil, fmt.Errorf("password rejected")
		},
	}
	config.AddHostKey(signer)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go serveTestSSHConnection(connection, config, home)
		}
	}()

	host, rawPort, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(rawPort)
	if err != nil {
		t.Fatal(err)
	}
	return host, port
}

func serveTestSSHConnection(connection net.Conn, config *ssh.ServerConfig, home string) {
	defer connection.Close()
	_, channels, requests, err := ssh.NewServerConn(connection, config)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(requests)
	for channelRequest := range channels {
		if channelRequest.ChannelType() != "session" {
			_ = channelRequest.Reject(ssh.UnknownChannelType, "unknown channel type")
			continue
		}
		channel, channelRequests, err := channelRequest.Accept()
		if err != nil {
			continue
		}
		go serveTestSSHSession(channel, channelRequests, home)
	}
}

func serveTestSSHSession(channel ssh.Channel, requests <-chan *ssh.Request, home string) {
	defer channel.Close()
	for request := range requests {
		if request.Type != "exec" {
			_ = request.Reply(false, nil)
			continue
		}
		var payload struct{ Command string }
		if err := ssh.Unmarshal(request.Payload, &payload); err != nil {
			_ = request.Reply(false, nil)
			return
		}
		_ = request.Reply(true, nil)

		command := exec.Command("sh", "-c", payload.Command)
		command.Env = append(os.Environ(), "HOME="+home)
		command.Dir = home
		var stdout bytes.Buffer
		var stderr bytes.Buffer
		command.Stdout = &stdout
		command.Stderr = &stderr
		err := command.Run()
		_, _ = channel.Write(stdout.Bytes())
		_, _ = channel.Stderr().Write(stderr.Bytes())
		status := uint32(0)
		if err != nil {
			status = 1
			if exitError, ok := err.(*exec.ExitError); ok {
				status = uint32(exitError.ExitCode())
			}
		}
		_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
		return
	}
}
