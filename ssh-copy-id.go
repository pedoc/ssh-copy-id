package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/term"
)

const (
	defaultPort          = 22
	defaultRemoteKeyPath = "~/.ssh/authorized_keys"
	maxConnectAttempts   = 3
	programVersion       = "2.0.7"
)

// DeployKey contains the settings needed to install a public key on a host.
type DeployKey struct {
	Hostname      string
	Username      string
	Password      string
	Port          int
	LocalKeyPath  string
	RemoteKeyPath string

	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
	reader *bufio.Reader
}

func newDeployKey(hostname, username, password string, port int, localKeyPath, remoteKeyPath string) (*DeployKey, error) {
	if username == "" {
		currentUser, err := user.Current()
		if err != nil {
			return nil, fmt.Errorf("get current user: %w", err)
		}
		username = currentUser.Username
	}
	if port == 0 {
		port = defaultPort
	}
	if remoteKeyPath == "" {
		remoteKeyPath = defaultRemoteKeyPath
	}

	d := &DeployKey{
		Hostname:      hostname,
		Username:      username,
		Password:      password,
		Port:          port,
		RemoteKeyPath: remoteKeyPath,
		stdin:         os.Stdin,
		stdout:        os.Stdout,
		stderr:        os.Stderr,
	}

	if localKeyPath == "" {
		keyPath, err := d.defaultLocalKeyPath()
		if err != nil {
			return nil, err
		}
		d.LocalKeyPath = keyPath
	} else {
		absolutePath, err := filepath.Abs(localKeyPath)
		if err != nil {
			return nil, fmt.Errorf("resolve key path %q: %w", localKeyPath, err)
		}
		d.LocalKeyPath = absolutePath
	}

	return d, nil
}

func (d *DeployKey) defaultLocalKeyPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("get home directory: %w", err)
	}
	sshDir := filepath.Join(home, ".ssh")
	publicKeyPath := filepath.Join(sshDir, "id_rsa.pub")
	privateKeyPath := filepath.Join(sshDir, "id_rsa")
	if _, err := os.Stat(publicKeyPath); errors.Is(err, os.ErrNotExist) {
		if err := d.ensureSSHKey(sshDir, publicKeyPath, privateKeyPath); err != nil {
			return "", err
		}
	} else if err != nil {
		return "", fmt.Errorf("inspect public key %q: %w", publicKeyPath, err)
	}
	return publicKeyPath, nil
}

// ensureSSHKey creates a Paramiko-compatible 4096-bit RSA key pair.
func (d *DeployKey) ensureSSHKey(sshDir, publicKeyPath, privateKeyPath string) error {
	if _, err := os.Stat(publicKeyPath); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect public key %q: %w", publicKeyPath, err)
	}
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		return fmt.Errorf("create SSH directory %q: %w", sshDir, err)
	}

	privateKey, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		return fmt.Errorf("generate RSA key: %w", err)
	}
	privatePEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(privateKey),
	})
	if err := os.WriteFile(privateKeyPath, privatePEM, 0600); err != nil {
		return fmt.Errorf("write private key %q: %w", privateKeyPath, err)
	}
	if err := os.Chmod(privateKeyPath, 0600); err != nil {
		return fmt.Errorf("set private key permissions: %w", err)
	}

	publicKey, err := ssh.NewPublicKey(&privateKey.PublicKey)
	if err != nil {
		return fmt.Errorf("encode public key: %w", err)
	}
	if err := os.WriteFile(publicKeyPath, ssh.MarshalAuthorizedKey(publicKey), 0644); err != nil {
		return fmt.Errorf("write public key %q: %w", publicKeyPath, err)
	}
	fmt.Fprintf(d.stdout, "SSH 密钥已生成：\n  - 私钥：%s\n  - 公钥：%s\n", privateKeyPath, publicKeyPath)
	return nil
}

func (d *DeployKey) localKey() (string, error) {
	data, err := os.ReadFile(d.LocalKeyPath)
	if err != nil {
		return "", fmt.Errorf("key file '%s' could not be opened", d.LocalKeyPath)
	}
	return strings.TrimSpace(string(data)), nil
}

func (d *DeployKey) authMethods(password string) ([]ssh.AuthMethod, func()) {
	methods := make([]ssh.AuthMethod, 0, 4)
	closers := make([]io.Closer, 0, 1)

	if socket := os.Getenv("SSH_AUTH_SOCK"); socket != "" {
		if conn, err := net.Dial("unix", socket); err == nil {
			methods = append(methods, ssh.PublicKeysCallback(agent.NewClient(conn).Signers))
			closers = append(closers, conn)
		}
	}
	if signers := loadDefaultSigners(password); len(signers) > 0 {
		methods = append(methods, ssh.PublicKeys(signers...))
	}
	if password != "" {
		methods = append(methods,
			ssh.Password(password),
			ssh.KeyboardInteractive(func(_ string, _ string, questions []string, echos []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range questions {
					if i >= len(echos) || !echos[i] {
						answers[i] = password
					}
				}
				return answers, nil
			}),
		)
	}

	return methods, func() {
		for _, closer := range closers {
			_ = closer.Close()
		}
	}
}

func loadDefaultSigners(password string) []ssh.Signer {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	keyNames := []string{"id_rsa", "id_ecdsa", "id_ed25519", "id_dsa"}
	signers := make([]ssh.Signer, 0, len(keyNames))
	for _, name := range keyNames {
		data, err := os.ReadFile(filepath.Join(home, ".ssh", name))
		if err != nil {
			continue
		}
		signer, err := ssh.ParsePrivateKey(data)
		if err != nil && password != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(data, []byte(password))
		}
		if err == nil {
			signers = append(signers, signer)
		}
	}
	return signers
}

func (d *DeployKey) connect(password string) (*ssh.Client, error) {
	auth, closeAuth := d.authMethods(password)
	defer closeAuth()

	config := &ssh.ClientConfig{
		User:            d.Username,
		Auth:            auth,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), // Matches Fabric's permissive first-use behavior.
		Timeout:         30 * time.Second,
	}
	address := net.JoinHostPort(d.Hostname, strconv.Itoa(d.Port))
	return ssh.Dial("tcp", address, config)
}

func isAuthenticationError(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "unable to authenticate") ||
		strings.Contains(message, "no supported methods remain") ||
		strings.Contains(message, "permission denied")
}

func (d *DeployKey) readPassword(prompt string) (string, error) {
	fmt.Fprint(d.stdout, prompt)
	if file, ok := d.stdin.(*os.File); ok && term.IsTerminal(int(file.Fd())) {
		password, err := term.ReadPassword(int(file.Fd()))
		fmt.Fprintln(d.stdout)
		return string(password), err
	}
	if d.reader == nil {
		d.reader = bufio.NewReader(d.stdin)
	}
	password, err := d.reader.ReadString('\n')
	if err != nil && !(errors.Is(err, io.EOF) && password != "") {
		return "", err
	}
	return strings.TrimSuffix(strings.TrimSuffix(password, "\n"), "\r"), nil
}

func (d *DeployKey) tryConnectWithPrompt() (*ssh.Client, error) {
	password := d.Password
	for attempt := 1; attempt <= maxConnectAttempts; attempt++ {
		client, err := d.connect(password)
		if err == nil {
			return client, nil
		}
		if !isAuthenticationError(err) {
			return nil, err
		}
		if attempt == maxConnectAttempts {
			return nil, err
		}
		password, err = d.readPassword(fmt.Sprintf("[%d] %s@%s's password: ", attempt, d.Username, d.Hostname))
		if err != nil {
			return nil, fmt.Errorf("read password: %w", err)
		}
		d.Password = password
	}
	return nil, errors.New("authentication failed")
}

func runRemote(client *ssh.Client, command string, visible bool, stdout, stderr io.Writer) (string, error) {
	session, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer session.Close()

	var output bytes.Buffer
	var errorOutput bytes.Buffer
	if visible {
		// SSH copies stdout and stderr concurrently. A shared lock also makes it
		// safe for callers to intentionally send both streams to one buffer.
		var outputLock sync.Mutex
		session.Stdout = lockedWriter{mutex: &outputLock, writer: stdout}
		session.Stderr = lockedWriter{mutex: &outputLock, writer: stderr}
	} else {
		session.Stdout = &output
		session.Stderr = &errorOutput
	}
	if err := session.Run(command); err != nil {
		if !visible && errorOutput.Len() > 0 {
			return output.String(), fmt.Errorf("%w: %s", err, strings.TrimSpace(errorOutput.String()))
		}
		return output.String(), err
	}
	return output.String(), nil
}

type lockedWriter struct {
	mutex  *sync.Mutex
	writer io.Writer
}

func (w lockedWriter) Write(data []byte) (int, error) {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	return w.writer.Write(data)
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}

func (d *DeployKey) resolvedRemoteKeyPath(client *ssh.Client) (string, error) {
	if d.RemoteKeyPath != "~" && !strings.HasPrefix(d.RemoteKeyPath, "~/") {
		return d.RemoteKeyPath, nil
	}
	home, err := runRemote(client, `printf '%s' "$HOME"`, false, d.stdout, d.stderr)
	if err != nil {
		return "", fmt.Errorf("resolve remote home directory: %w", err)
	}
	if d.RemoteKeyPath == "~" {
		return home, nil
	}
	return path.Join(home, strings.TrimPrefix(d.RemoteKeyPath, "~/")), nil
}

func (d *DeployKey) command(client *ssh.Client, command string, visible bool) (string, error) {
	output, err := runRemote(client, command, visible, d.stdout, d.stderr)
	if err != nil {
		return output, fmt.Errorf("Command failed: %s: %w", command, err)
	}
	return output, nil
}

// Deploy installs the configured public key unless it is already present.
func (d *DeployKey) Deploy() error {
	key, err := d.localKey()
	if err != nil {
		return err
	}
	client, err := d.tryConnectWithPrompt()
	if err != nil {
		return err
	}
	defer client.Close()

	fprintln(d.stdout, "Information:")
	if _, err := d.command(client, "uname -a", true); err != nil {
		return err
	}
	fprintln(d.stdout)

	remoteKeyPath, err := d.resolvedRemoteKeyPath(client)
	if err != nil {
		return err
	}
	quotedPath := shellQuote(remoteKeyPath)
	exists, err := d.command(client, "[ -f "+quotedPath+" ] && printf 1 || printf 0", false)
	if err != nil {
		return err
	}

	copied := 0
	if strings.TrimSpace(exists) == "1" {
		authorizedKeys, err := d.command(client, "cat "+quotedPath, false)
		if err != nil {
			return err
		}
		if !strings.Contains(authorizedKeys, key) {
			command := "printf '\\n%s\\n' " + shellQuote(key) + " >> " + quotedPath
			if _, err := d.command(client, command, false); err != nil {
				return err
			}
			copied++
		} else {
			fmt.Fprintf(d.stdout, "WARNING: ssh public key already exists in '%s'\n", d.RemoteKeyPath)
		}
	} else {
		directory := path.Dir(remoteKeyPath)
		if _, err := d.command(client, "mkdir -p "+shellQuote(directory), false); err != nil {
			return err
		}
		command := "printf '%s\\n' " + shellQuote(key) + " > " + quotedPath
		if _, err := d.command(client, command, false); err != nil {
			return err
		}
		if _, err := d.command(client, "chmod 600 "+quotedPath, false); err != nil {
			return err
		}
		copied++
	}

	fprintln(d.stdout)
	fprintln(d.stdout, "Number of keys copied: ", copied)
	fprintf(d.stdout, "Now try logging into the machine with: 'ssh %s@%s'\n", d.Username, d.Hostname)
	return nil
}

func fprintln(w io.Writer, values ...interface{}) {
	fmt.Fprintln(w, values...)
}

func fprintf(w io.Writer, format string, values ...interface{}) {
	fmt.Fprintf(w, format, values...)
}

type cliOptions struct {
	hostname     string
	username     string
	identityFile string
	password     string
	port         int
	help         bool
	version      bool
}

func usage(w io.Writer, program string) {
	fmt.Fprintf(w, "usage: %s [-h] [-V] [-i [IDENTITY_FILE]] [-p [PORT]] [-P [PASSWORD]] [user@]machine\n\n", program)
	fprintln(w, "ssh-copy-id by Zhengyi")
	fprintln(w)
	fprintln(w, "positional arguments:")
	fprintln(w, "  hostname              [user@]machine")
	fprintln(w)
	fprintln(w, "options:")
	fprintln(w, "  -h, --help            show this help message and exit")
	fprintln(w, "  -V, --version         show program's version number and exit")
	fprintln(w, "  -i [IDENTITY_FILE]    defaults to ~/.ssh/id_rsa.pub")
	fprintln(w, "  -p [PORT]             defaults to 22")
	fprintln(w, "  -P [PASSWORD]         password")
}

func parseCLI(args []string) (cliOptions, error) {
	options := cliOptions{port: defaultPort}
	positionals := make([]string, 0, 1)
	for i := 0; i < len(args); i++ {
		argument := args[i]
		switch argument {
		case "-h", "--help":
			options.help = true
		case "-V", "--version":
			options.version = true
		case "-i", "-p", "-P":
			option := argument
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
				continue
			}
			i++
			if err := setCLIOption(&options, option, args[i]); err != nil {
				return options, err
			}
		default:
			if len(argument) > 2 && (strings.HasPrefix(argument, "-i") ||
				strings.HasPrefix(argument, "-p") || strings.HasPrefix(argument, "-P")) {
				option := argument[:2]
				value := strings.TrimPrefix(argument[2:], "=")
				if err := setCLIOption(&options, option, value); err != nil {
					return options, err
				}
				continue
			}
			if strings.HasPrefix(argument, "-") {
				return options, fmt.Errorf("unrecognized argument %s", argument)
			}
			positionals = append(positionals, argument)
		}
	}
	if options.help || options.version {
		return options, nil
	}
	if len(positionals) != 1 {
		return options, errors.New("exactly one [user@]machine argument is required")
	}

	target := positionals[0]
	if strings.Count(target, "@") > 1 {
		return options, fmt.Errorf("unrecognized [user@]machine %s", target)
	}
	if strings.Contains(target, "@") {
		parts := strings.SplitN(target, "@", 2)
		options.username = parts[0]
		options.hostname = parts[1]
	} else {
		options.hostname = target
	}
	if options.hostname == "" {
		return options, fmt.Errorf("unrecognized [user@]machine %s", target)
	}
	if options.port < 1 || options.port > 65535 {
		return options, fmt.Errorf("port must be between 1 and 65535")
	}
	return options, nil
}

func setCLIOption(options *cliOptions, option, value string) error {
	switch option {
	case "-i":
		options.identityFile = value
	case "-P":
		options.password = value
	case "-p":
		port, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("invalid port %q", value)
		}
		options.port = port
	}
	return nil
}

func run(args []string, stdout, stderr io.Writer) int {
	program := "ssh-copy-id"
	if len(os.Args) > 0 {
		program = filepath.Base(os.Args[0])
	}
	options, err := parseCLI(args)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %s\n", err)
		usage(stderr, program)
		return 2
	}
	if options.help {
		usage(stdout, program)
		return 0
	}
	if options.version {
		fmt.Fprintf(stdout, "%s %s\n", program, programVersion)
		return 0
	}

	deployer, err := newDeployKey(options.hostname, options.username, options.password, options.port, options.identityFile, "")
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %s\n", err)
		return 1
	}
	deployer.stdout = stdout
	deployer.stderr = stderr
	if err := deployer.Deploy(); err != nil {
		fmt.Fprintf(stderr, "ERROR: %s\n", err)
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
