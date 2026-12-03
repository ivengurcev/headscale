package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

const (
	headscaleBinary = "/ko-app/headscale"
	settleTime      = time.Second
	shutdownTimeout = 30 * time.Second
)

func main() {
	args := os.Args[1:]
	if len(args) == 0 || args[0] != "serve" {
		log.Fatal(syscall.Exec(headscaleBinary, append([]string{headscaleBinary}, args...), os.Environ()))
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if err := supervise(ctx, args); err != nil {
		log.Print(err)
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() > 0 {
			os.Exit(exit.ExitCode())
		}
		os.Exit(1)
	}
}

func supervise(ctx context.Context, args []string) error {
	ip := net.ParseIP(os.Getenv("HEADSCALE_IP"))
	certPath, keyPath := os.Getenv("CERTBOT_CERT_PATH"), os.Getenv("CERTBOT_KEY_PATH")
	dir := filepath.Dir(certPath)
	if ip == nil || !filepath.IsAbs(certPath) || !filepath.IsAbs(keyPath) || dir != filepath.Dir(keyPath) {
		return errors.New("set HEADSCALE_IP and absolute CERTBOT_CERT_PATH and CERTBOT_KEY_PATH in the same live directory")
	}

	stage, err := os.MkdirTemp("", "headscale-tls-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)

	active, err := validatedPair(ip, certPath, keyPath)
	if err != nil {
		return fmt.Errorf("initial TLS pair: %w", err)
	}
	activeDir, err := active.stage(stage)
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return nil
	}
	child, err := startHeadscale(args, activeDir)
	if err != nil {
		return err
	}

	watchCtx, cancelWatch := context.WithCancel(ctx)
	changes := make(chan struct{}, 1)
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		watchLineage(watchCtx, dir, filepath.Base(certPath), filepath.Base(keyPath), changes)
	}()
	defer func() {
		cancelWatch()
		<-watchDone
	}()

	timer := time.NewTimer(settleTime)
	timer.Stop()
	defer timer.Stop()
	var settled <-chan time.Time

	for {
		select {
		case <-ctx.Done():
			return child.stop()
		case err := <-child.done:
			if ctx.Err() != nil {
				return err
			}
			if err == nil {
				err = errors.New("unexpected clean exit")
			}
			return fmt.Errorf("Headscale exited: %w", err)
		case <-changes:
			timer.Reset(settleTime)
			settled = timer.C
		case <-settled:
			settled = nil
			next, err := validatedPair(ip, certPath, keyPath)
			if err != nil {
				log.Printf("TLS update rejected: %v", err)
				continue
			}
			if slices.EqualFunc(active.chain, next.chain, slices.Equal) {
				continue
			}
			nextDir, err := next.stage(stage)
			if err != nil {
				log.Printf("TLS update could not be staged: %v", err)
				continue
			}
			if ctx.Err() == nil {
				log.Print("TLS certificate changed; restarting Headscale")
			}
			if err := child.stop(); err != nil {
				return err
			}
			if ctx.Err() != nil {
				return nil
			}
			child, err = startHeadscale(args, nextDir)
			if err != nil {
				return err
			}
			if err := os.RemoveAll(activeDir); err != nil {
				log.Printf("Could not remove retired TLS files: %v", err)
			}
			active, activeDir = next, nextDir
		}
	}
}

type tlsPair struct {
	cert, key []byte
	chain     [][]byte
}

func validatedPair(ip net.IP, certPath, keyPath string) (tlsPair, error) {
	var pair tlsPair
	cert, err := os.ReadFile(certPath)
	if err != nil {
		return pair, err
	}
	key, err := os.ReadFile(keyPath)
	if err != nil {
		return pair, err
	}
	parsed, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return pair, err
	}
	leaf := parsed.Leaf
	if leaf == nil {
		leaf, err = x509.ParseCertificate(parsed.Certificate[0])
		if err != nil {
			return pair, err
		}
	}
	intermediates := x509.NewCertPool()
	for _, der := range parsed.Certificate[1:] {
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			return pair, err
		}
		intermediates.AddCert(certificate)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		DNSName:       ip.String(),
		Intermediates: intermediates,
	}); err != nil {
		return pair, err
	}
	return tlsPair{cert: cert, key: key, chain: parsed.Certificate}, nil
}

func (pair tlsPair) stage(parent string) (string, error) {
	dir, err := os.MkdirTemp(parent, "pair-")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(dir, "fullchain.pem"), pair.cert, 0600); err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	if err := os.WriteFile(filepath.Join(dir, "privkey.pem"), pair.key, 0600); err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	return dir, nil
}

type headscaleProcess struct {
	cmd  *exec.Cmd
	done <-chan error
}

func startHeadscale(args []string, dir string) (headscaleProcess, error) {
	cmd := exec.Command(headscaleBinary, args...)
	cmd.Env = append(os.Environ(),
		"HEADSCALE_TLS_CERT_PATH="+filepath.Join(dir, "fullchain.pem"),
		"HEADSCALE_TLS_KEY_PATH="+filepath.Join(dir, "privkey.pem"),
	)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		return headscaleProcess{}, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	return headscaleProcess{cmd: cmd, done: done}, nil
}

func (child headscaleProcess) stop() error {
	if err := child.cmd.Process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return fmt.Errorf("signal Headscale: %w", err)
	}
	timer := time.NewTimer(shutdownTimeout)
	defer timer.Stop()
	select {
	case err := <-child.done:
		if exit, ok := err.(*exec.ExitError); ok {
			if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signal() == syscall.SIGTERM {
				// Headscale can receive SIGTERM before installing its handler.
				return nil
			}
		}
		return err
	case <-timer.C:
		_ = child.cmd.Process.Kill()
		<-child.done
		return errors.New("Headscale did not shut down within 30 seconds; killed")
	}
}

func watchLineage(ctx context.Context, dir, certName, keyName string, changes chan<- struct{}) {
	notify := func() {
		select {
		case changes <- struct{}{}:
		default:
		}
	}

	for ctx.Err() == nil {
		if err := watchOnce(ctx, dir, certName, keyName, notify); ctx.Err() == nil {
			log.Printf("TLS watch interrupted: %v; retrying", err)
			timer := time.NewTimer(5 * time.Second)
			select {
			case <-ctx.Done():
			case <-timer.C:
			}
			timer.Stop()
		}
	}
}

func watchOnce(ctx context.Context, dir, certName, keyName string, notify func()) error {
	reader, writer, err := os.Pipe()
	if err != nil {
		return err
	}
	defer reader.Close()
	ctx, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(ctx, "/usr/bin/inotifywait", "--monitor",
		"--event", "create,delete,moved_to,moved_from,close_write,attrib,delete_self,move_self,unmount",
		"--format", "event %e %f", "--", dir)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	cmd.Stdout, cmd.Stderr = writer, writer
	err = cmd.Start()
	writer.Close()
	if err != nil {
		cancel()
		return err
	}
	defer func() {
		cancel()
		_ = cmd.Wait()
	}()

	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case line == "Watches established.":
			// Catch changes since the initial load or while the watch was down.
			notify()
		case strings.HasPrefix(line, "event "):
			event, name, _ := strings.Cut(strings.TrimPrefix(line, "event "), " ")
			switch event {
			case "DELETE_SELF", "MOVE_SELF", "UNMOUNT":
				return fmt.Errorf("%s: %s", dir, event)
			}
			if name == certName || name == keyName {
				notify()
			}
		case line != "Setting up watches.":
			log.Print(line)
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	return errors.New("inotifywait stopped")
}
